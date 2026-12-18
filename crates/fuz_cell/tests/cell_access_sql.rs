//! Every listing form admits exactly what the one read admits.
//!
//! Every listing form embeds the one read's view text (`can_view_cell_sql`),
//! so this holds each form's embedding (its binding, liveness clause, joins
//! and limit placement), not the rule: a mistake in the shared text moves both
//! sides alike. The stated cases (`cell_for_viewer.rs`, and the role-scope
//! cases below) hold the rule itself.
//!
//! The relation lists, `cell_list` and the visible-ids read filter in SQL,
//! before their limit; the verb gates decide on the one read
//! (`query_cell_for_viewer`). This seeds a matrix — every review marker
//! (unset, admitted, pending, rejected) × visibility × grant (none,
//! actor-shaped, role-shaped, each at `viewer` and `editor`) × owner (an
//! actor, system) — links each cell into all four relation lists, and checks,
//! for every caller kind (anonymous, owner, actor grant holder, role grant
//! holder, stranger, admin), that each list, `cell_list` and
//! `query_cell_visible_ids` return exactly the cells the one read admits the
//! caller to view. A tombstoned cell rides along to pin the liveness clause.
//!
//! Beside the comparison, what a comparison with the one read (which reads a
//! live row) can't make: no listing form returns a deleted cell, whatever
//! grants it kept; the `shared_with` list never holds a cell the caller owns;
//! and the stated role-scope cases (`src/cell_role_scope_cases.json`, the
//! table both spines run), each answer written out, run against the SQL forms
//! (each `query_cell_list` shape, `load_many_within`, a relation list standing
//! for the rest, `grants_for_caller`) and the one read's level; and
//! `root_reviewer_sql` read directly on a live and a deleted root.
//! Mirrors the TS `src/test/db/cell_access_sql.db.test.ts`,
//! `cell_queries.shared_with.db.test.ts` and `cell_access_sql.role_scope.db.test.ts`.

mod common;

use std::collections::BTreeSet;

use common::fresh_db;
use fuz_auth::{AccountRow, ActorRow, ROLE_ADMIN, RequestActorContext, RoleGrantRow};
use fuz_cell::CellAccess;
use fuz_cell::CellError;
use fuz_cell::cell_access_sql::{
    CellViewer, CellViewerSqlParams, caller_role_grants_cte, root_reviewer_sql,
};
use fuz_cell::cell_field_queries::{
    query_cell_field_list_for_source, query_cell_field_list_for_target, query_cell_field_set,
};
use fuz_cell::cell_grant_queries::{
    query_cell_grant_create, query_cell_grant_list_for_cell, query_cell_grants_for_caller_in_cells,
};
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_item_queries::{
    query_cell_item_insert, query_cell_item_list_for_child, query_cell_item_list_for_parent,
};
use fuz_cell::cell_queries::{
    CellListParams, query_cell_create, query_cell_delete, query_cell_for_viewer, query_cell_list,
    query_cell_load_many_within, query_cell_visible_ids,
};
use fuz_cell::cell_schema::CellVisibility;
use fuz_db::Pool;
use fuz_testing::seed_account_actor;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

/// The cells among `ids` the one read admits `auth` to view — the reference
/// each listing form is held to.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed read"
)]
async fn viewable_ids(
    client: &deadpool_postgres::Object,
    auth: Option<&RequestActorContext>,
    ids: &[Uuid],
) -> BTreeSet<Uuid> {
    let mut viewable = BTreeSet::new();
    for id in ids {
        let read = query_cell_for_viewer(client, auth, *id)
            .await
            .expect("one read");
        if read.is_some_and(|read| read.access != CellAccess::None) {
            viewable.insert(*id);
        }
    }
    viewable
}

/// The role a role-shaped grant in the matrix names.
const MEMBER_ROLE: &str = "member";

async fn seed_caller(pool: &Pool, username: &str, roles: &[&str]) -> RequestActorContext {
    let (account_id, actor_id) = seed_account_actor(pool, username).await;
    RequestActorContext {
        account: AccountRow {
            id: account_id,
            username: username.to_owned(),
        },
        actor: ActorRow {
            id: actor_id,
            account_id,
            name: username.to_owned(),
        },
        role_grants: roles
            .iter()
            .map(|r| RoleGrantRow {
                id: Uuid::nil(),
                actor_id,
                role: (*r).to_owned(),
                scope_id: None,
            })
            .collect(),
    }
}

#[derive(Clone, Copy)]
enum Grant {
    None,
    Actor,
    Role,
}

/// The view matrix: every review marker × visibility × grant (none,
/// actor-shaped to `grantee`, role-shaped to `MEMBER_ROLE`, each at `viewer`
/// and `editor`) × owner (`owner`, system), then a public cell `owner` owns,
/// returned apart as well, for the caller to tombstone.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup"
)]
async fn seed_view_matrix(
    client: &deadpool_postgres::Object,
    owner: &RequestActorContext,
    grantee: &RequestActorContext,
) -> (Vec<Uuid>, Uuid) {
    let create = async |visibility, review_state: Option<&str>, created_by| {
        query_cell_create(
            client,
            &json!({}),
            Some("note"),
            Some(visibility),
            None,
            None,
            None,
            review_state,
            None,
            created_by,
        )
        .await
        .expect("create cell")
        .id
    };
    let mut matrix: Vec<Uuid> = Vec::new();
    // (an unknown marker is unrepresentable: the `cell_review_state_known` CHECK)
    for review_state in [None, Some("admitted"), Some("pending"), Some("rejected")] {
        for visibility in [CellVisibility::Public, CellVisibility::Private] {
            for (grant, level) in [
                (Grant::None, CellGrantLevel::Viewer),
                (Grant::Actor, CellGrantLevel::Viewer),
                (Grant::Role, CellGrantLevel::Viewer),
                (Grant::Actor, CellGrantLevel::Editor),
                (Grant::Role, CellGrantLevel::Editor),
            ] {
                for created_by in [Some(owner.actor.id), None] {
                    let cell = create(visibility, review_state, created_by).await;
                    let principal = match grant {
                        Grant::None => None,
                        Grant::Actor => Some(CellGrantPrincipalInput::Actor {
                            actor_id: grantee.actor.id,
                        }),
                        Grant::Role => Some(CellGrantPrincipalInput::Role {
                            role: MEMBER_ROLE.to_owned(),
                            scope_id: None,
                        }),
                    };
                    if let Some(principal) = principal {
                        query_cell_grant_create(
                            client,
                            cell,
                            level,
                            &principal,
                            Some(owner.actor.id),
                        )
                        .await
                        .expect("grant");
                    }
                    matrix.push(cell);
                }
            }
        }
    }
    // A tombstoned public cell: live for nobody.
    let tombstoned = create(CellVisibility::Public, None, Some(owner.actor.id)).await;
    matrix.push(tombstoned);

    (matrix, tombstoned)
}

#[tokio::test]
async fn every_listing_form_admits_exactly_what_the_one_read_admits() {
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let grantee = seed_caller(&pool, "grantee", &[]).await;
    let member = seed_caller(&pool, "member", &[MEMBER_ROLE]).await;
    let stranger = seed_caller(&pool, "stranger", &[]).await;
    let admin = seed_caller(&pool, "admin", &[ROLE_ADMIN]).await;
    let client = pool.get().await.unwrap();

    let create = async |visibility, review_state: Option<&str>, created_by| {
        query_cell_create(
            &client,
            &json!({}),
            Some("note"),
            Some(visibility),
            None,
            None,
            None,
            review_state,
            None,
            created_by,
        )
        .await
        .expect("create cell")
        .id
    };

    // The hubs every matrix cell links to and from — public, unreviewed,
    // ownerless, so each caller passes the gate the verbs put on them.
    let source = create(CellVisibility::Public, None, None).await;
    let target = create(CellVisibility::Public, None, None).await;
    let parent = create(CellVisibility::Public, None, None).await;
    let child = create(CellVisibility::Public, None, None).await;

    let (matrix, tombstoned) = seed_view_matrix(&client, &owner, &grantee).await;

    for (i, cell) in matrix.iter().enumerate() {
        let name = format!("f{i:03}");
        let position = format!("p{i:03}");
        query_cell_field_set(&client, source, &name, *cell)
            .await
            .unwrap();
        query_cell_field_set(&client, *cell, "link", target)
            .await
            .unwrap();
        query_cell_item_insert(&client, parent, &position, *cell)
            .await
            .unwrap();
        query_cell_item_insert(&client, *cell, "a0", child)
            .await
            .unwrap();
    }
    assert!(
        query_cell_delete(&client, tombstoned, Some(owner.actor.id))
            .await
            .unwrap()
    );

    let callers: [(&str, Option<&RequestActorContext>); 6] = [
        ("anonymous", None),
        ("owner", Some(&owner)),
        ("actor grant holder", Some(&grantee)),
        ("role grant holder", Some(&member)),
        ("stranger", Some(&stranger)),
        ("admin", Some(&admin)),
    ];
    for (label, auth) in callers {
        let expected = viewable_ids(&client, auth, &matrix).await;
        assert!(!expected.is_empty(), "{label}: the matrix admits something");
        assert!(
            !expected.contains(&tombstoned),
            "{label}: a tombstone is never admitted"
        );
        if label != "admin" {
            assert!(
                expected.len() < matrix.len() - 1,
                "{label}: the matrix refuses something"
            );
        }
        let visible: BTreeSet<Uuid> = query_cell_visible_ids(&client, auth, &matrix)
            .await
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(visible, expected, "{label}: the visible ids");

        let viewer = CellViewer::new(auth);
        let forward_fields: BTreeSet<Uuid> =
            query_cell_field_list_for_source(&client, &viewer, source, None, None)
                .await
                .unwrap()
                .iter()
                .map(|f| f.target_id)
                .collect();
        assert_eq!(forward_fields, expected, "{label}: forward fields");
        let reverse_fields: BTreeSet<Uuid> =
            query_cell_field_list_for_target(&client, &viewer, target, None)
                .await
                .unwrap()
                .iter()
                .map(|f| f.source_id)
                .collect();
        assert_eq!(reverse_fields, expected, "{label}: reverse fields");
        let forward_items: BTreeSet<Uuid> =
            query_cell_item_list_for_parent(&client, &viewer, parent, None, None)
                .await
                .unwrap()
                .iter()
                .map(|i| i.child_id)
                .collect();
        assert_eq!(forward_items, expected, "{label}: forward items");
        let reverse_items: BTreeSet<Uuid> =
            query_cell_item_list_for_child(&client, &viewer, child, None)
                .await
                .unwrap()
                .iter()
                .map(|i| i.parent_id)
                .collect();
        assert_eq!(reverse_items, expected, "{label}: reverse items");

        // `cell_list` embeds the same predicate; with no governing roots in
        // the matrix its steward arm admits nothing more.
        let listed: BTreeSet<Uuid> = query_cell_list(
            &client,
            &CellListParams {
                ids: Some(&matrix),
                viewer: CellViewer::new(auth),
                limit: 1_000,
                ..CellListParams::default()
            },
        )
        .await
        .unwrap()
        .iter()
        .map(|c| c.id)
        .collect();
        assert_eq!(listed, expected, "{label}: cell_list");
    }
}

#[tokio::test]
async fn the_view_filter_runs_before_the_limit() {
    // Hidden sources older than a visible one never crowd it out of a page.
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let client = pool.get().await.unwrap();
    let create = async |visibility| {
        query_cell_create(
            &client,
            &json!({}),
            Some("note"),
            Some(visibility),
            None,
            None,
            None,
            None,
            None,
            Some(owner.actor.id),
        )
        .await
        .expect("create cell")
        .id
    };
    let target = create(CellVisibility::Public).await;
    let child = create(CellVisibility::Public).await;
    for _ in 0..5 {
        let hidden = create(CellVisibility::Private).await;
        query_cell_field_set(&client, hidden, "link", target)
            .await
            .unwrap();
        query_cell_item_insert(&client, hidden, "a0", child)
            .await
            .unwrap();
    }
    let visible = create(CellVisibility::Public).await;
    query_cell_field_set(&client, visible, "link", target)
        .await
        .unwrap();
    query_cell_item_insert(&client, visible, "a0", child)
        .await
        .unwrap();

    let anonymous = CellViewer::new(None);
    let fields = query_cell_field_list_for_target(&client, &anonymous, target, Some(1))
        .await
        .unwrap();
    assert_eq!(
        fields.iter().map(|f| f.source_id).collect::<Vec<_>>(),
        [visible]
    );
    let items = query_cell_item_list_for_child(&client, &anonymous, child, Some(1))
        .await
        .unwrap();
    assert_eq!(
        items.iter().map(|i| i.parent_id).collect::<Vec<_>>(),
        [visible]
    );
}

/// A caller holding `grants` — `(role, scope)` pairs, so scoped role grants
/// and a scoped admin grant ride the matrix.
async fn seed_scoped_caller(
    pool: &Pool,
    username: &str,
    grants: &[(&str, Option<Uuid>)],
) -> RequestActorContext {
    let mut caller = seed_caller(pool, username, &[]).await;
    let actor_id = caller.actor.id;
    caller.role_grants = grants
        .iter()
        .map(|(role, scope_id)| RoleGrantRow {
            id: Uuid::nil(),
            actor_id,
            role: (*role).to_owned(),
            scope_id: *scope_id,
        })
        .collect();
    caller
}

#[tokio::test]
async fn scoped_principals_admit_in_every_listing_form_what_the_one_read_admits() {
    // Scoped role grants on both sides, a scoped (non-global) admin grant, an
    // editor-level grant, and a multi-role caller.
    let pool = fresh_db().await;
    let scope_a = Uuid::new_v4();
    let scope_b = Uuid::new_v4();
    let owner = seed_caller(&pool, "owner", &[]).await;
    let grantee = seed_caller(&pool, "grantee", &[]).await;
    let scoped_admin =
        seed_scoped_caller(&pool, "scoped_admin", &[(ROLE_ADMIN, Some(scope_a))]).await;
    let member_a = seed_scoped_caller(&pool, "member_a", &[(MEMBER_ROLE, Some(scope_a))]).await;
    let member_b = seed_scoped_caller(&pool, "member_b", &[(MEMBER_ROLE, Some(scope_b))]).await;
    let member_global = seed_scoped_caller(&pool, "member_global", &[(MEMBER_ROLE, None)]).await;
    let multi = seed_scoped_caller(
        &pool,
        "multi",
        &[
            ("other", Some(scope_b)),
            (MEMBER_ROLE, Some(scope_a)),
            ("third", None),
        ],
    )
    .await;
    let client = pool.get().await.unwrap();
    let create = async |visibility, review_state: Option<&str>| {
        query_cell_create(
            &client,
            &json!({}),
            Some("note"),
            Some(visibility),
            None,
            None,
            None,
            review_state,
            None,
            Some(owner.actor.id),
        )
        .await
        .expect("create cell")
        .id
    };
    let source = create(CellVisibility::Public, None).await;
    let target = create(CellVisibility::Public, None).await;
    let parent = create(CellVisibility::Public, None).await;
    let child = create(CellVisibility::Public, None).await;

    let principals: Vec<(CellGrantLevel, CellGrantPrincipalInput)> = vec![
        (
            CellGrantLevel::Viewer,
            CellGrantPrincipalInput::Role {
                role: MEMBER_ROLE.to_owned(),
                scope_id: None,
            },
        ),
        (
            CellGrantLevel::Viewer,
            CellGrantPrincipalInput::Role {
                role: MEMBER_ROLE.to_owned(),
                scope_id: Some(scope_a),
            },
        ),
        (
            CellGrantLevel::Viewer,
            CellGrantPrincipalInput::Role {
                role: MEMBER_ROLE.to_owned(),
                scope_id: Some(scope_b),
            },
        ),
        (
            CellGrantLevel::Viewer,
            CellGrantPrincipalInput::Role {
                role: "other".to_owned(),
                scope_id: Some(scope_a),
            },
        ),
        (
            CellGrantLevel::Editor,
            CellGrantPrincipalInput::Actor {
                actor_id: grantee.actor.id,
            },
        ),
    ];
    let mut matrix: Vec<Uuid> = Vec::new();
    for review_state in [None, Some("admitted"), Some("pending")] {
        // no grant
        matrix.push(create(CellVisibility::Private, review_state).await);
        for (level, principal) in &principals {
            let cell = create(CellVisibility::Private, review_state).await;
            query_cell_grant_create(&client, cell, *level, principal, Some(owner.actor.id))
                .await
                .expect("grant");
            matrix.push(cell);
        }
    }
    for (i, cell) in matrix.iter().enumerate() {
        query_cell_field_set(&client, source, &format!("f{i:03}"), *cell)
            .await
            .unwrap();
        query_cell_field_set(&client, *cell, "link", target)
            .await
            .unwrap();
        query_cell_item_insert(&client, parent, &format!("p{i:03}"), *cell)
            .await
            .unwrap();
        query_cell_item_insert(&client, *cell, "a0", child)
            .await
            .unwrap();
    }
    let callers: [(&str, &RequestActorContext); 6] = [
        ("scoped admin", &scoped_admin),
        ("member global", &member_global),
        ("member @a", &member_a),
        ("member @b", &member_b),
        ("multi-role", &multi),
        ("editor grantee", &grantee),
    ];
    for (label, auth) in callers {
        let auth = Some(auth);
        let expected = viewable_ids(&client, auth, &matrix).await;
        // a scoped admin grant is no admin: every matrix cell is private
        assert_eq!(
            expected.is_empty(),
            label == "scoped admin",
            "{label}: admits"
        );
        assert!(expected.len() < matrix.len(), "{label}: refuses something");
        let viewer = CellViewer::new(auth);
        let got: BTreeSet<Uuid> =
            query_cell_field_list_for_source(&client, &viewer, source, None, None)
                .await
                .unwrap()
                .iter()
                .map(|f| f.target_id)
                .collect();
        assert_eq!(got, expected, "{label}: forward fields");
        let got: BTreeSet<Uuid> = query_cell_field_list_for_target(&client, &viewer, target, None)
            .await
            .unwrap()
            .iter()
            .map(|f| f.source_id)
            .collect();
        assert_eq!(got, expected, "{label}: reverse fields");
        let got: BTreeSet<Uuid> =
            query_cell_item_list_for_parent(&client, &viewer, parent, None, None)
                .await
                .unwrap()
                .iter()
                .map(|i| i.child_id)
                .collect();
        assert_eq!(got, expected, "{label}: forward items");
        let got: BTreeSet<Uuid> = query_cell_item_list_for_child(&client, &viewer, child, None)
            .await
            .unwrap()
            .iter()
            .map(|i| i.parent_id)
            .collect();
        assert_eq!(got, expected, "{label}: reverse items");
    }
}

/// The ids `query_cell_list` answers `viewer`, in either shape.
async fn list_ids(
    client: &deadpool_postgres::Object,
    viewer: &RequestActorContext,
    ids: Option<&[Uuid]>,
    shared_with_caller_only: bool,
) -> Result<BTreeSet<Uuid>, CellError> {
    let rows = query_cell_list(
        client,
        &CellListParams {
            ids,
            viewer: CellViewer::new(Some(viewer)),
            shared_with_caller_only,
            limit: 1_000,
            ..CellListParams::default()
        },
    )
    .await?;
    Ok(rows.iter().map(|c| c.id).collect())
}

/// A cell grant to seed: its level and principal.
type GrantSpec = (CellGrantLevel, CellGrantPrincipalInput);

/// No listing form returns a deleted cell to anyone, whatever grants it kept:
/// a delete leaves its grant rows, and no read takes a deleted row.
#[tokio::test]
async fn no_listing_form_returns_a_deleted_cell() {
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[MEMBER_ROLE]).await;
    let holder = seed_caller(&pool, "holder", &[MEMBER_ROLE]).await;
    let admin = seed_caller(&pool, "admin", &[ROLE_ADMIN]).await;
    let client = pool.get().await.unwrap();
    let create = async |visibility, created_by: Option<Uuid>| {
        query_cell_create(
            &client,
            &json!({}),
            Some("note"),
            Some(visibility),
            None,
            None,
            None,
            None,
            None,
            created_by,
        )
        .await
        .expect("create cell")
        .id
    };
    let holder_grant = (
        CellGrantLevel::Viewer,
        CellGrantPrincipalInput::Actor {
            actor_id: holder.actor.id,
        },
    );
    let role_grant = (
        CellGrantLevel::Editor,
        CellGrantPrincipalInput::Role {
            role: MEMBER_ROLE.to_owned(),
            scope_id: None,
        },
    );
    let source = create(CellVisibility::Public, None).await;
    let target = create(CellVisibility::Public, None).await;
    let parent = create(CellVisibility::Public, None).await;
    let child = create(CellVisibility::Public, None).await;
    // every arm that would admit each one if it were live
    let shapes: [(CellVisibility, Option<Uuid>, Vec<&GrantSpec>); 5] = [
        (CellVisibility::Public, Some(owner.actor.id), vec![]),
        (
            CellVisibility::Private,
            Some(owner.actor.id),
            vec![&holder_grant],
        ),
        (
            CellVisibility::Private,
            Some(owner.actor.id),
            vec![&role_grant],
        ),
        (CellVisibility::Private, Some(holder.actor.id), vec![]),
        (
            CellVisibility::Private,
            None,
            vec![&holder_grant, &role_grant],
        ),
    ];
    let mut deleted: Vec<Uuid> = Vec::new();
    for (visibility, created_by, grants) in &shapes {
        let cell = create(*visibility, *created_by).await;
        for (level, principal) in grants {
            query_cell_grant_create(&client, cell, *level, principal, Some(owner.actor.id))
                .await
                .expect("grant");
        }
        deleted.push(cell);
    }
    // the control: live, granted to the holder, so every form returns it to them
    let live = create(CellVisibility::Private, Some(owner.actor.id)).await;
    query_cell_grant_create(
        &client,
        live,
        holder_grant.0,
        &holder_grant.1,
        Some(owner.actor.id),
    )
    .await
    .expect("grant");
    let all: Vec<Uuid> = deleted.iter().copied().chain([live]).collect();
    for (i, cell) in all.iter().enumerate() {
        query_cell_field_set(&client, source, &format!("f{i:03}"), *cell)
            .await
            .unwrap();
        query_cell_field_set(&client, *cell, "link", target)
            .await
            .unwrap();
        query_cell_item_insert(&client, parent, &format!("p{i:03}"), *cell)
            .await
            .unwrap();
        query_cell_item_insert(&client, *cell, "a0", child)
            .await
            .unwrap();
    }
    for cell in &deleted {
        assert!(query_cell_delete(&client, *cell, None).await.unwrap());
    }
    let mut kept = 0;
    for cell in &deleted {
        kept += query_cell_grant_list_for_cell(&client, *cell)
            .await
            .unwrap()
            .len();
    }
    assert_eq!(kept, 4, "the deleted cells kept their grants");

    let callers: [(&str, Option<&RequestActorContext>); 4] = [
        ("anonymous", None),
        ("holder", Some(&holder)),
        ("owner", Some(&owner)),
        ("admin", Some(&admin)),
    ];
    for (label, auth) in callers {
        let viewer = CellViewer::new(auth);
        let mut forms: Vec<(&str, BTreeSet<Uuid>)> = Vec::new();
        for shared_with_caller_only in [false, true] {
            let listed = query_cell_list(
                &client,
                &CellListParams {
                    viewer: CellViewer::new(auth),
                    shared_with_caller_only,
                    limit: 1_000,
                    ..CellListParams::default()
                },
            )
            .await
            .unwrap()
            .iter()
            .map(|c| c.id)
            .collect();
            let name = if shared_with_caller_only {
                "cell_list shared_with"
            } else {
                "cell_list"
            };
            forms.push((name, listed));
        }
        let within = query_cell_load_many_within(&client, &viewer, &all, 1_000_000)
            .await
            .unwrap()
            .expect("within its bound");
        forms.push(("load_many_within", within.iter().map(|c| c.id).collect()));
        forms.push((
            "forward fields",
            query_cell_field_list_for_source(&client, &viewer, source, None, None)
                .await
                .unwrap()
                .iter()
                .map(|f| f.target_id)
                .collect(),
        ));
        forms.push((
            "reverse fields",
            query_cell_field_list_for_target(&client, &viewer, target, None)
                .await
                .unwrap()
                .iter()
                .map(|f| f.source_id)
                .collect(),
        ));
        forms.push((
            "forward items",
            query_cell_item_list_for_parent(&client, &viewer, parent, None, None)
                .await
                .unwrap()
                .iter()
                .map(|i| i.child_id)
                .collect(),
        ));
        forms.push((
            "reverse items",
            query_cell_item_list_for_child(&client, &viewer, child, None)
                .await
                .unwrap()
                .iter()
                .map(|i| i.parent_id)
                .collect(),
        ));
        for (form, ids) in &forms {
            assert!(
                deleted.iter().all(|d| !ids.contains(d)),
                "{label}: {form} returned a deleted cell"
            );
            if label == "holder" {
                assert!(ids.contains(&live), "{label}: {form} control");
            }
        }
    }
}

/// `shared_with: 'me'` lists what a grant lets the caller view and the caller
/// doesn't own: an owned cell never appears, even under a grant naming the
/// caller by actor or by a role it holds.
#[tokio::test]
async fn shared_with_never_lists_a_cell_the_caller_owns() {
    let pool = fresh_db().await;
    let caller = seed_caller(&pool, "caller", &[MEMBER_ROLE]).await;
    let other = seed_caller(&pool, "other", &[]).await;
    let client = pool.get().await.unwrap();
    let granted_cell = async |created_by: Uuid| {
        let cell = query_cell_create(
            &client,
            &json!({}),
            Some("note"),
            Some(CellVisibility::Private),
            None,
            None,
            None,
            None,
            None,
            Some(created_by),
        )
        .await
        .expect("create cell")
        .id;
        query_cell_grant_create(
            &client,
            cell,
            CellGrantLevel::Viewer,
            &CellGrantPrincipalInput::Actor {
                actor_id: caller.actor.id,
            },
            Some(created_by),
        )
        .await
        .expect("actor grant");
        query_cell_grant_create(
            &client,
            cell,
            CellGrantLevel::Editor,
            &CellGrantPrincipalInput::Role {
                role: MEMBER_ROLE.to_owned(),
                scope_id: None,
            },
            Some(created_by),
        )
        .await
        .expect("role grant");
        cell
    };
    let owned = granted_cell(caller.actor.id).await;
    let shared = granted_cell(other.actor.id).await;
    let listed = list_ids(&client, &caller, None, true).await.unwrap();
    assert_eq!(listed, BTreeSet::from([shared]));
    assert!(!listed.contains(&owned));
}

/// A scope symbol of the stated role-scope cases: two distinct scopes,
/// each mapped to an id of the run's own.
#[derive(Debug, Clone, Copy, Deserialize)]
enum ScopeSym {
    S,
    T,
}

/// A contribution's review marker, as the table spells it.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ScopeReview {
    Admitted,
    Pending,
    Rejected,
}

impl ScopeReview {
    /// The marker as the `review_state` column holds it.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Pending => "pending",
            Self::Rejected => "rejected",
        }
    }
}

/// The stated role-scope table. Every key is declared, so a misspelled or
/// unknown one fails the parse; the ones this reader doesn't take are
/// named with a leading `_`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeCaseTable {
    #[serde(rename = "about")]
    _about: serde::de::IgnoredAny,
    cases: Vec<ScopeCase>,
}

/// The role grant the caller holds: a role at a scope, or global (`null`,
/// which the table must write out).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeCaseHeld {
    role: String,
    #[serde(deserialize_with = "Option::deserialize")]
    scope: Option<ScopeSym>,
}

/// The role-shaped cell grant: a role at a scope, or at any (`null`, which
/// the table must write out).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeCaseGrant {
    level: CellGrantLevel,
    role: String,
    #[serde(deserialize_with = "Option::deserialize")]
    scope: Option<ScopeSym>,
}

/// One stated case: the caller holds `held`; the private cell another
/// actor owns carries `grant` and the review marker `review` (`null` is
/// unreviewed, written out). `names_caller` is whether the grant names the
/// caller (its role, at the held scope or any), `view` whether the cell
/// reaches the caller, `edit` whether the caller edits it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeCase {
    name: String,
    held: ScopeCaseHeld,
    grant: ScopeCaseGrant,
    #[serde(deserialize_with = "Option::deserialize")]
    review: Option<ScopeReview>,
    names_caller: bool,
    view: bool,
    edit: bool,
}

/// The stated role-scope cases, each answer written out, against every SQL
/// form: `cell_list` in both shapes, `load_many_within` and a relation list
/// give the cell exactly when the case gives view; `grants_for_caller` returns
/// the grant exactly when it names the caller, whatever its level or the
/// cell's review marker; and the one read answers the level the case gives
/// (`Edit`, else `View`, else `None`), never `Manage`, and `None` without the
/// held grant, so the grant decided it. The cases are `src/cell_role_scope_cases.json`, a
/// byte-identical copy of the table the TS
/// `cell_access_sql.role_scope.db.test.ts` runs.
#[tokio::test]
async fn role_scope_matching_as_stated_in_every_sql_form() {
    let table: ScopeCaseTable =
        serde_json::from_str(include_str!("../src/cell_role_scope_cases.json")).expect("the table");
    assert!(!table.cases.is_empty(), "no stated cases");
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let caller_actor = seed_caller(&pool, "caller", &[]).await.actor.id;
    let client = pool.get().await.unwrap();
    let s = Uuid::new_v4();
    let t = Uuid::new_v4();
    let scope_id = |sym: Option<ScopeSym>| {
        sym.map(|sym| match sym {
            ScopeSym::S => s,
            ScopeSym::T => t,
        })
    };
    let hub = query_cell_create(
        &client,
        &json!({}),
        None,
        Some(CellVisibility::Public),
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("hub")
    .id;
    let mut wrong: Vec<String> = Vec::new();
    for (i, c) in table.cases.iter().enumerate() {
        let cell = query_cell_create(
            &client,
            &json!({}),
            Some("note"),
            Some(CellVisibility::Private),
            None,
            None,
            None,
            c.review.map(ScopeReview::as_str),
            None,
            Some(owner.actor.id),
        )
        .await
        .expect("create cell")
        .id;
        let grant = query_cell_grant_create(
            &client,
            cell,
            c.grant.level,
            &CellGrantPrincipalInput::Role {
                role: c.grant.role.clone(),
                scope_id: scope_id(c.grant.scope),
            },
            Some(owner.actor.id),
        )
        .await
        .expect("grant");
        query_cell_item_insert(&client, hub, &format!("p{i:03}"), cell)
            .await
            .unwrap();
        let caller = scoped_caller_ctx(caller_actor, &[(&c.held.role, scope_id(c.held.scope))]);
        let viewer = CellViewer::new(Some(&caller));
        let level = async |auth: &RequestActorContext| {
            query_cell_for_viewer(&client, Some(auth), cell)
                .await
                .unwrap()
                .expect("a live cell has a row")
                .access
        };
        let want = if c.edit {
            CellAccess::Edit
        } else if c.view {
            CellAccess::View
        } else {
            CellAccess::None
        };
        let got = level(&caller).await;
        if got != want {
            wrong.push(format!("the one read's level: {}: got {got:?}", c.name));
        }
        let bare = scoped_caller_ctx(caller_actor, &[]);
        let got = level(&bare).await;
        if got != CellAccess::None {
            wrong.push(format!("without the held grant: {}: got {got:?}", c.name));
        }
        let answers = [
            (
                "cell_list",
                list_ids(&client, &caller, Some(&[cell]), false)
                    .await
                    .unwrap()
                    .contains(&cell),
                c.view,
            ),
            (
                "cell_list shared_with",
                list_ids(&client, &caller, Some(&[cell]), true)
                    .await
                    .unwrap()
                    .contains(&cell),
                c.view,
            ),
            (
                "load_many_within",
                query_cell_load_many_within(&client, &viewer, &[cell], 1_000_000)
                    .await
                    .unwrap()
                    .expect("within its bound")
                    .iter()
                    .any(|r| r.id == cell),
                c.view,
            ),
            (
                "item_list_for_parent",
                query_cell_item_list_for_parent(&client, &viewer, hub, None, None)
                    .await
                    .unwrap()
                    .iter()
                    .any(|r| r.child_id == cell),
                c.view,
            ),
            (
                "grants_for_caller",
                {
                    let ids: Vec<Uuid> =
                        query_cell_grants_for_caller_in_cells(&client, &[cell], &viewer)
                            .await
                            .unwrap()
                            .iter()
                            .map(|g| g.id)
                            .collect();
                    assert!(ids.iter().all(|id| *id == grant.id), "{}", c.name);
                    !ids.is_empty()
                },
                c.names_caller,
            ),
        ];
        for (form, got, want) in answers {
            if got != want {
                wrong.push(format!("{form}: {}: got {got}", c.name));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "cases a form answers otherwise than stated: {wrong:#?}"
    );
}

/// A caller context for the seeded actor `actor_id` holding `grants`, as
/// `(role, scope)` pairs.
fn scoped_caller_ctx(actor_id: Uuid, grants: &[(&str, Option<Uuid>)]) -> RequestActorContext {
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
                id: Uuid::nil(),
                actor_id,
                role: (*role).to_owned(),
                scope_id: *scope_id,
            })
            .collect(),
    }
}

/// `root_reviewer_sql` read directly, each answer written out from the
/// statement: a live root's reviewers are its manager (a global admin or its
/// owner) and the holders of a moderator role scoped to it, and a deleted root
/// has none. Mirrors the TS `src/test/db/cell_access_sql.reviewer.db.test.ts`.
#[tokio::test]
async fn root_reviewer_sql_answers_as_stated_on_a_live_and_a_deleted_root() {
    const MODERATOR: &str = "moderator";
    let pool = fresh_db().await;
    let (_, owner) = seed_account_actor(&pool, "reviewer_root_owner").await;
    let (_, admin) = seed_account_actor(&pool, "reviewer_admin").await;
    let (_, moderator) = seed_account_actor(&pool, "reviewer_moderator").await;
    let (_, global_moderator) = seed_account_actor(&pool, "reviewer_global_moderator").await;
    let (_, stranger) = seed_account_actor(&pool, "reviewer_stranger").await;
    let client = pool.get().await.unwrap();

    let create_root = async || {
        query_cell_create(
            &client,
            &json!({}),
            Some("space"),
            Some(CellVisibility::Public),
            None,
            None,
            None,
            None,
            None,
            Some(owner),
        )
        .await
        .unwrap()
        .id
    };
    let live = create_root().await;
    let deleted = create_root().await;
    assert!(
        query_cell_delete(&client, deleted, Some(owner))
            .await
            .unwrap()
    );

    let sql = format!(
        "WITH {cte} SELECT {reviewer} AS reviewer FROM cell r WHERE r.id = $6",
        cte = caller_role_grants_cte("$3", "$4"),
        reviewer = root_reviewer_sql(
            "r",
            CellViewerSqlParams {
                is_admin: "$1",
                actor_id: "$2",
            },
            "$5",
        ),
    );
    let moderator_roles = vec![MODERATOR];
    let reviewer_of = async |viewer: &CellViewer<'_>, root: Uuid| -> Option<String> {
        let [is_admin, actor_id, roles, scope_ids] = viewer.sql_params();
        let rows = client
            .query(
                &sql,
                &[
                    is_admin,
                    actor_id,
                    roles,
                    scope_ids,
                    &moderator_roles,
                    &root,
                ],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "the reviewer read missed the root");
        rows[0].get("reviewer")
    };

    for (root, is_live) in [(live, true), (deleted, false)] {
        let callers: [(&str, CellViewer<'_>, Option<&str>); 7] = [
            (
                "a global admin",
                CellViewer::for_actor(admin, [(ROLE_ADMIN, None)]),
                Some("manager"),
            ),
            (
                "the owner",
                CellViewer::for_actor(owner, []),
                Some("manager"),
            ),
            (
                "a moderator scoped to the root",
                CellViewer::for_actor(moderator, [(MODERATOR, Some(root))]),
                Some("moderator"),
            ),
            (
                "a moderator held globally",
                CellViewer::for_actor(global_moderator, [(MODERATOR, None)]),
                None,
            ),
            ("a stranger", CellViewer::for_actor(stranger, []), None),
            ("anonymous", CellViewer::Anonymous, None),
            (
                "the unrestricted viewer",
                CellViewer::Unrestricted,
                Some("manager"),
            ),
        ];
        for (label, viewer, live_expected) in callers {
            let expected = if is_live { live_expected } else { None };
            assert_eq!(
                reviewer_of(&viewer, root).await.as_deref(),
                expected,
                "{} root: {label}",
                if is_live { "a live" } else { "a deleted" },
            );
        }
    }
}
