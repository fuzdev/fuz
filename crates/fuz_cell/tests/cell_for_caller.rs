//! `query_cell_for_caller`, the read a cell gate takes when it needs the row,
//! held to the statement of who reaches a cell by expectations written out from it:
//! the level by visibility and caller, a system cell, and a scoped `admin`
//! row.
//!
//! These are the cases a comparison could share a mistake on, and the read's
//! own shape: a missing and a deleted id answer `None`, a hidden one its row
//! at [`CellAccess::None`]. Every level read here is also read through
//! `query_cell_access_for_caller`, the level alone, which must answer the
//! same. Mirrors the TS
//! `src/test/db/cell_queries.for_caller.db.test.ts`.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use crate::common;

use common::fresh_db;
use fuz_auth::{AccountRow, ActorRow, ROLE_ADMIN, RequestActorContext, RoleGrantRow};
use fuz_cell::cell_grant_queries::query_cell_grant_create;
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_queries::{
    CellCreateQueryInput, query_cell_access_for_caller, query_cell_create, query_cell_delete,
    query_cell_for_caller,
};
use fuz_cell::{CellAccess, CellVisibility};
use fuz_testing::seed_actor;
use serde_json::json;
use uuid::Uuid;

const MEMBER: &str = "member";

/// A caller acting as `actor_id`, holding `grants` as `(role, scope)` pairs
/// (what the request's loader would have read: active grants only).
fn ctx(actor_id: Uuid, grants: &[(&str, Option<Uuid>)]) -> RequestActorContext {
    let account_id = Uuid::new_v4();
    RequestActorContext {
        account: AccountRow {
            id: account_id,
            username: "caller".to_owned(),
        },
        actor: ActorRow {
            id: actor_id,
            account_id,
            name: "caller".to_owned(),
        },
        role_grants: grants
            .iter()
            .map(|(role, scope_id)| RoleGrantRow {
                id: Uuid::new_v4(),
                actor_id,
                role: (*role).to_owned(),
                scope_id: *scope_id,
            })
            .collect(),
    }
}

/// A root `note` cell owned by `created_by`.
async fn create(
    client: &deadpool_postgres::Object,
    created_by: Option<Uuid>,
    visibility: CellVisibility,
) -> Uuid {
    query_cell_create(
        client,
        CellCreateQueryInput {
            kind: Some("note"),
            visibility: Some(visibility),
            created_by,
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("create cell")
    .id
}

async fn grant(
    client: &deadpool_postgres::Object,
    cell_id: Uuid,
    level: CellGrantLevel,
    principal: CellGrantPrincipalInput,
) {
    query_cell_grant_create(client, cell_id, level, &principal, None)
        .await
        .expect("grant");
}

const fn actor_principal(actor_id: Uuid) -> CellGrantPrincipalInput {
    CellGrantPrincipalInput::Actor { actor_id }
}

fn role_principal(role: &str) -> CellGrantPrincipalInput {
    CellGrantPrincipalInput::Role {
        role: role.to_owned(),
        scope_id: None,
    }
}

/// The caller's level on `id`, asserting the read finds the row and the
/// level-only read ([`query_cell_access_for_caller`]) answers the same level.
async fn access_of(
    client: &deadpool_postgres::Object,
    auth: Option<&RequestActorContext>,
    id: Uuid,
) -> CellAccess {
    let access = query_cell_for_caller(client, auth, id)
        .await
        .expect("one read")
        .expect("a live cell is read")
        .access;
    let level_only = query_cell_access_for_caller(client, auth, id)
        .await
        .expect("level-only read");
    assert_eq!(level_only, Some(access), "the level-only read's level");
    access
}

#[tokio::test]
async fn a_missing_and_a_deleted_id_read_none_a_hidden_one_its_row_at_none() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "fv_owner").await;
    let stranger = seed_actor(&pool, "fv_stranger").await;
    let hidden = create(&client, Some(owner), CellVisibility::Private).await;
    let deleted = create(&client, Some(owner), CellVisibility::Public).await;
    assert!(query_cell_delete(&client, deleted).await.expect("delete"));
    let viewer = ctx(stranger, &[]);
    let read = async |auth: &RequestActorContext, id| {
        query_cell_for_caller(&client, Some(auth), id)
            .await
            .expect("one read")
    };
    assert!(read(&viewer, Uuid::new_v4()).await.is_none(), "missing");
    assert!(read(&viewer, deleted).await.is_none(), "deleted");
    let owner_view = ctx(owner, &[]);
    assert!(
        read(&owner_view, deleted).await.is_none(),
        "owner's deleted"
    );
    let found = read(&viewer, hidden)
        .await
        .expect("a hidden cell has a row");
    assert_eq!(found.cell.id, hidden);
    assert_eq!(found.access, CellAccess::None);
    // the level-only read answers the same: `None` for a miss, the level otherwise
    let level = async |auth: &RequestActorContext, id| {
        query_cell_access_for_caller(&client, Some(auth), id)
            .await
            .expect("level-only read")
    };
    assert_eq!(level(&viewer, Uuid::new_v4()).await, None, "missing, level");
    assert_eq!(level(&viewer, deleted).await, None, "deleted, level");
    assert_eq!(
        level(&owner_view, deleted).await,
        None,
        "owner's deleted, level"
    );
    assert_eq!(level(&viewer, hidden).await, Some(CellAccess::None));
    assert_eq!(level(&owner_view, hidden).await, Some(CellAccess::Manage));
}

#[tokio::test]
async fn the_level_by_visibility_and_caller() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "lv_owner").await;
    let stranger = seed_actor(&pool, "lv_stranger").await;
    let holder = seed_actor(&pool, "lv_holder").await;
    let role_holder = seed_actor(&pool, "lv_role_holder").await;
    let admin = seed_actor(&pool, "lv_admin").await;
    let owner_ctx = ctx(owner, &[]);
    let stranger_ctx = ctx(stranger, &[]);
    let holder_ctx = ctx(holder, &[]);
    let role_ctx = ctx(role_holder, &[(MEMBER, None)]);
    let admin_ctx = ctx(admin, &[(ROLE_ADMIN, None)]);
    for visibility in [CellVisibility::Public, CellVisibility::Private] {
        let m = format!("{visibility:?}");
        let viewers = create(&client, Some(owner), visibility).await;
        grant(
            &client,
            viewers,
            CellGrantLevel::Viewer,
            actor_principal(holder),
        )
        .await;
        grant(
            &client,
            viewers,
            CellGrantLevel::Viewer,
            role_principal(MEMBER),
        )
        .await;
        let editors = create(&client, Some(owner), visibility).await;
        grant(
            &client,
            editors,
            CellGrantLevel::Editor,
            role_principal(MEMBER),
        )
        .await;
        let as_public = if visibility == CellVisibility::Public {
            CellAccess::View
        } else {
            CellAccess::None
        };
        assert_eq!(
            access_of(&client, None, viewers).await,
            as_public,
            "anon {m}"
        );
        assert_eq!(
            access_of(&client, Some(&stranger_ctx), viewers).await,
            as_public,
            "stranger {m}"
        );
        assert_eq!(
            access_of(&client, Some(&owner_ctx), viewers).await,
            CellAccess::Manage,
            "owner {m}"
        );
        assert_eq!(
            access_of(&client, Some(&admin_ctx), viewers).await,
            CellAccess::Manage,
            "admin {m}"
        );
        assert_eq!(
            access_of(&client, Some(&holder_ctx), viewers).await,
            CellAccess::View,
            "actor grant {m}"
        );
        assert_eq!(
            access_of(&client, Some(&role_ctx), viewers).await,
            CellAccess::View,
            "role grant {m}"
        );
        // an editor grant edits an owned cell
        assert_eq!(
            access_of(&client, Some(&role_ctx), editors).await,
            CellAccess::Edit,
            "role editor grant {m}"
        );
    }
}

/// The edit level is read off the one grant that names the caller: a
/// `viewer` grant naming the caller beside an `editor` grant naming someone
/// else gives view, never edit, whether the two name an actor or a role.
#[tokio::test]
async fn the_edit_level_reads_the_editor_grant_that_names_the_caller() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "lg_owner").await;
    let caller = seed_actor(&pool, "lg_caller").await;
    let other = seed_actor(&pool, "lg_other").await;
    let cases = [
        (
            "a viewer actor grant, another actor's editor grant",
            ctx(caller, &[]),
            actor_principal(caller),
            actor_principal(other),
        ),
        (
            "a viewer role grant, another role's editor grant",
            ctx(caller, &[(MEMBER, None)]),
            role_principal(MEMBER),
            role_principal("other"),
        ),
    ];
    for (label, auth, viewer, editor) in cases {
        let cell = create(&client, Some(owner), CellVisibility::Private).await;
        grant(&client, cell, CellGrantLevel::Viewer, viewer.clone()).await;
        grant(&client, cell, CellGrantLevel::Editor, editor).await;
        assert_eq!(
            access_of(&client, Some(&auth), cell).await,
            CellAccess::View,
            "{label}"
        );
        // the control: the caller's own grant at editor edits
        let control = create(&client, Some(owner), CellVisibility::Private).await;
        grant(&client, control, CellGrantLevel::Editor, viewer).await;
        assert_eq!(
            access_of(&client, Some(&auth), control).await,
            CellAccess::Edit,
            "{label}: control"
        );
    }
}

#[tokio::test]
async fn a_system_cell_an_editor_grant_gives_view_never_edit_a_global_admin_manages_it() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "sys_owner").await;
    let caller = seed_actor(&pool, "sys_caller").await;
    let editors = [
        (
            "an actor editor grant",
            ctx(caller, &[]),
            actor_principal(caller),
        ),
        (
            "a role editor grant",
            ctx(caller, &[(MEMBER, None)]),
            role_principal(MEMBER),
        ),
    ];
    for (label, auth, principal) in editors {
        let system = create(&client, None, CellVisibility::Private).await;
        grant(&client, system, CellGrantLevel::Editor, principal.clone()).await;
        assert_eq!(
            access_of(&client, Some(&auth), system).await,
            CellAccess::View,
            "{label}: system"
        );
        // the control: the same grant edits an owned cell
        let owned = create(&client, Some(owner), CellVisibility::Private).await;
        grant(&client, owned, CellGrantLevel::Editor, principal).await;
        assert_eq!(
            access_of(&client, Some(&auth), owned).await,
            CellAccess::Edit,
            "{label}: owned"
        );
    }
    let admin = ctx(caller, &[(ROLE_ADMIN, None)]);
    let system = create(&client, None, CellVisibility::Private).await;
    assert_eq!(
        access_of(&client, Some(&admin), system).await,
        CellAccess::Manage
    );
}

#[tokio::test]
async fn a_scoped_admin_row_is_no_admin_no_bypass() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "sa_owner").await;
    let caller = seed_actor(&pool, "sa_caller").await;
    let scope = create(&client, Some(owner), CellVisibility::Public).await;
    let scoped = ctx(caller, &[(ROLE_ADMIN, Some(scope))]);
    let global = ctx(caller, &[(ROLE_ADMIN, None)]);
    let private_cell = create(&client, Some(owner), CellVisibility::Private).await;
    let system_public = create(&client, None, CellVisibility::Public).await;
    assert_eq!(
        access_of(&client, Some(&scoped), private_cell).await,
        CellAccess::None,
        "private"
    );
    assert_eq!(
        access_of(&client, Some(&scoped), system_public).await,
        CellAccess::View,
        "system"
    );
    // scoped at the cell itself, still no bypass
    let at_itself = ctx(caller, &[(ROLE_ADMIN, Some(private_cell))]);
    assert_eq!(
        access_of(&client, Some(&at_itself), private_cell).await,
        CellAccess::None,
        "scoped at the cell itself"
    );
    assert_eq!(
        access_of(&client, Some(&global), private_cell).await,
        CellAccess::Manage,
        "control"
    );
    assert_eq!(
        access_of(&client, Some(&global), system_public).await,
        CellAccess::Manage,
        "control"
    );
}

#[tokio::test]
async fn an_unauthenticated_caller_reads_as_anonymous() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let public_id = create(&client, None, CellVisibility::Public).await;
    let private_id = create(&client, None, CellVisibility::Private).await;
    assert_eq!(access_of(&client, None, public_id).await, CellAccess::View);
    assert_eq!(access_of(&client, None, private_id).await, CellAccess::None);
}

/// The one read runs prepared: each of its two statements lands in the
/// connection's statement cache once (`fuz_db::query_opt_prepared`), and a
/// second read reuses it.
#[tokio::test]
async fn the_one_read_runs_prepared() {
    let db = fresh_db().await;
    let client = db.get().await.expect("pool get");
    let owner = seed_actor(&db, "owner").await;
    let id = create(&client, Some(owner), CellVisibility::Private).await;
    let auth = ctx(owner, &[]);
    assert_eq!(client.statement_cache.size(), 0);

    for _ in 0..2 {
        query_cell_for_caller(&client, Some(&auth), id)
            .await
            .expect("read");
        query_cell_access_for_caller(&client, Some(&auth), id)
            .await
            .expect("read the level");
    }
    assert_eq!(client.statement_cache.size(), 2);
}
