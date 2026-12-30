//! `cell_delete` against a scoped grant at the cell it deletes, against a
//! live database.
//!
//! A cell may be a scope ([`fuz_cell::CellScopeExists`]), so `cell_delete`
//! takes the cell's scope lock exclusive
//! ([`fuz_auth::query_scope_lock_exclusive`]) before its row, after its
//! manage gate. Every write that brings a grant or an offer into a scope takes it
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
//! A caller refused by the manage gate never reaches the lock, so a stranger's
//! delete of a private cell answers its 404 without waiting on a grant there.
//!
//! After the scope lock it takes the cell's row, so a delete across an
//! uncommitted write of the cell waits on that too, and its audit row holds
//! the cell as the write left it.
//!
//! Twin of `fuz_app`'s `src/test/auth/cell_actions.scope_lock.races.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;

use fuz_actions::perform_action::PerformActionOptions;
use fuz_auth::actor_queries::{CreateRoleGrantInput, query_create_role_grant};
use fuz_auth::{
    AUTH_MIGRATIONS, CredentialType, GrantPath, RoleRegistry, RoleSpec, ScopeKindRegistry,
    ScopeKindSpec,
};
use fuz_cell::cell_queries::{CellCreateQueryInput, query_cell_create, query_cell_update};
use fuz_cell::{CELL_MIGRATIONS, CellScopeExists, CellVisibility};
use fuz_cell_actions::{CellSpecSetOptions, ERROR_CELL_NOT_FOUND, build_cell_spec_set};
use fuz_db::Pool;
use fuz_testing::{
    TestEngine, TestingDbOptions, assert_rpc_ok, dispatch_options, perform_as, query_scalar, race,
    rpc_refusal, seed_account_actor, seed_actor,
};
use serde_json::{Value, json};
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
        build_cell_spec_set(CellSpecSetOptions::new(
            Arc::new(roles.expect("the roles")),
            None,
        )),
    )
}

/// Unrevoked grants at `scope_id`.
async fn active_grants(pool: &Pool, scope_id: Uuid) -> i64 {
    query_scalar(
        pool,
        "SELECT count(*) FROM role_grant WHERE scope_id = $1 AND revoked_at IS NULL",
        &[&scope_id],
    )
    .await
}

/// A private `space` cell owned by `owner_actor`.
async fn seed_space(pool: &Pool, path: Option<&str>, owner_actor: Uuid) -> Uuid {
    query_cell_create(
        &pool.get().await.unwrap(),
        CellCreateQueryInput {
            kind: Some(SCOPE_KIND),
            visibility: Some(CellVisibility::Private),
            path,
            created_by: Some(owner_actor),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("the space")
    .id
}

/// Race a delete of a `space` cell against an uncommitted scoped grant at it;
/// returns the grants left active at it.
async fn race_delete_across_grant(scope_registered: bool) -> i64 {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool, scope_registered);
    let (owner, owner_actor) = seed_account_actor(&pool, "scope_lock_owner").await;
    let grantee_actor = seed_actor(&pool, "scope_lock_grantee").await;
    let space = seed_space(&pool, None, owner_actor).await;
    let (granted, deleted, waited) = race!(
        &pool,
        first: |tx| query_create_role_grant(&tx, CreateRoleGrantInput { scope_kind: Some(SCOPE_KIND), scope_id: Some(space), ..CreateRoleGrantInput::new(grantee_actor, ROLE, None) }),
        second: perform_as(&options, "cell_delete", json!({ "cell_id": space }), owner, CredentialType::Session).await
    );
    granted.expect("the grant");
    assert!(waited, "the delete waits on the grant's scope lock");
    assert_rpc_ok(deleted);
    let live: bool = query_scalar(
        &pool,
        "SELECT deleted_at IS NULL FROM cell WHERE id = $1",
        &[&space],
    )
    .await;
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

/// A stranger's delete of a private cell, across an uncommitted grant at it,
/// is refused by the manage gate and never waits on the grant's scope lock.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_strangers_delete_never_waits_on_an_uncommitted_grant_at_the_cell() {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool, true);
    let (_, owner_actor) = seed_account_actor(&pool, "scope_lock_owner").await;
    let grantee_actor = seed_actor(&pool, "scope_lock_grantee").await;
    let (stranger, _) = seed_account_actor(&pool, "scope_lock_stranger").await;
    let space = seed_space(&pool, None, owner_actor).await;
    let (granted, refused, waited) = race!(
        &pool,
        first: |tx| query_create_role_grant(&tx, CreateRoleGrantInput { scope_kind: Some(SCOPE_KIND), scope_id: Some(space), ..CreateRoleGrantInput::new(grantee_actor, ROLE, None) }),
        second: perform_as(&options, "cell_delete", json!({ "cell_id": space }), stranger, CredentialType::Session).await
    );
    granted.expect("the grant");
    assert!(
        !waited,
        "the gate refuses the stranger ahead of the scope lock"
    );
    let (status, reason) = rpc_refusal(&refused);
    assert_eq!((status.as_u16(), reason), (404, Some(ERROR_CELL_NOT_FOUND)));
    let live: bool = query_scalar(
        &pool,
        "SELECT deleted_at IS NULL FROM cell WHERE id = $1",
        &[&space],
    )
    .await;
    assert!(live, "the cell stays");
}

/// A delete across an uncommitted change of the cell's path waits on the
/// change, then audits the new path.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_delete_waits_on_an_uncommitted_path_change_then_audits_the_new_path() {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool, true);
    let (owner, owner_actor) = seed_account_actor(&pool, "path_change_owner").await;
    let space = seed_space(&pool, Some("/before"), owner_actor).await;
    let (moved, deleted, waited) = race!(
        &pool,
        first: |tx| query_cell_update(&tx, space, None, None, Some(Some("/after")), None),
        second: perform_as(&options, "cell_delete", json!({ "cell_id": space }), owner, CredentialType::Session).await
    );
    moved.expect("the path change").expect("the cell");
    assert!(waited, "the delete waits on the path change");
    assert_rpc_ok(deleted);
    let audited: String = query_scalar(
        &pool,
        "SELECT metadata::text FROM audit_log WHERE event_type = 'cell_delete'",
        &[],
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&audited).unwrap(),
        json!({ "cell_id": space, "kind": SCOPE_KIND, "path": "/after" })
    );
}
