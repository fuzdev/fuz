//! PG-backed equivalence of `can_view_cell_sql` with `can_view_cell`.
//!
//! The relation lists and `cell_list` filter in SQL, before their limit, with
//! the predicate `cell_view_sql` builds; the verb gates and the `cell_get`
//! bundle run `can_view_cell` in memory. The two must admit exactly the same
//! cells, so this seeds a matrix — every review marker (unset, admitted,
//! pending, rejected) × visibility × grant (none, actor-shaped, role-shaped,
//! each at `viewer` and `editor`) × owner (an actor, system) — links each
//! cell into all four
//! relation lists, and checks, for every caller kind (anonymous, owner, actor
//! grant holder, role grant holder, stranger, admin), that each list and
//! `cell_list` return exactly the cells `can_view_cell` admits. A tombstoned
//! cell rides along to pin the liveness clause.
//!
//! Beside the comparison, what a comparison with `can_view_cell` can't make:
//! no listing form returns a deleted cell, whatever grants it kept; the
//! `shared_with` list never holds a cell the caller owns; and the stated
//! role-scope cases, each answer written out, run against the SQL forms (each
//! `query_cell_list` shape, `load_many_within`, a relation list standing for
//! the rest, `grants_for_caller`).
//! Mirrors the TS `src/test/db/cell_view_sql.db.test.ts`,
//! `cell_queries.shared_with.db.test.ts` and `cell_view_sql.role_scope.db.test.ts`.

mod common;

use std::collections::{BTreeSet, HashMap};

use common::fresh_db;
use fuz_auth::{AccountRow, ActorRow, ROLE_ADMIN, RequestActorContext, RoleGrantRow};
use fuz_cell::CellError;
use fuz_cell::can_view_cell;
use fuz_cell::cell_field_queries::{
    query_cell_field_list_for_source, query_cell_field_list_for_target, query_cell_field_set,
};
use fuz_cell::cell_grant_queries::{
    query_cell_grant_create, query_cell_grant_list_for_cells, query_cell_grants_for_caller_in_cells,
};
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput, CellGrantRow};
use fuz_cell::cell_item_queries::{
    query_cell_item_insert, query_cell_item_list_for_child, query_cell_item_list_for_parent,
};
use fuz_cell::cell_queries::{
    CellListParams, query_cell_create, query_cell_delete, query_cell_list, query_cell_load_many,
    query_cell_load_many_within,
};
use fuz_cell::cell_schema::CellVisibility;
use fuz_cell::cell_view_sql::CellViewer;
use fuz_db::Pool;
use fuz_testing::seed_account_actor;
use serde_json::json;
use uuid::Uuid;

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

#[tokio::test]
async fn the_sql_view_filter_admits_exactly_what_can_view_cell_admits() {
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
                            &client,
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

    // What `can_view_cell` admits, over the rows and grants the verbs load.
    let rows = query_cell_load_many(&client, &matrix).await.unwrap();
    let grants = query_cell_grant_list_for_cells(&client, &matrix)
        .await
        .unwrap();
    let mut grants_by_cell: HashMap<Uuid, Vec<CellGrantRow>> = HashMap::new();
    for g in grants {
        grants_by_cell.entry(g.cell_id).or_default().push(g);
    }

    let callers: [(&str, Option<&RequestActorContext>); 6] = [
        ("anonymous", None),
        ("owner", Some(&owner)),
        ("actor grant holder", Some(&grantee)),
        ("role grant holder", Some(&member)),
        ("stranger", Some(&stranger)),
        ("admin", Some(&admin)),
    ];
    for (label, auth) in callers {
        let expected: BTreeSet<Uuid> = rows
            .iter()
            .filter(|row| {
                let grants = grants_by_cell.get(&row.id).map_or(&[][..], Vec::as_slice);
                can_view_cell(auth, *row, Some(grants))
            })
            .map(|row| row.id)
            .collect();
        assert!(!expected.is_empty(), "{label}: the matrix admits something");
        assert!(
            !expected.contains(&tombstoned),
            "{label}: a tombstone is never admitted"
        );
        if label != "admin" {
            assert!(
                expected.len() < rows.len(),
                "{label}: the matrix refuses something"
            );
        }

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
async fn scoped_principals_admit_the_same_cells_in_sql_and_in_memory() {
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
    let rows = query_cell_load_many(&client, &matrix).await.unwrap();
    let mut grants_by_cell: HashMap<Uuid, Vec<CellGrantRow>> = HashMap::new();
    for g in query_cell_grant_list_for_cells(&client, &matrix)
        .await
        .unwrap()
    {
        grants_by_cell.entry(g.cell_id).or_default().push(g);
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
        let expected: BTreeSet<Uuid> = rows
            .iter()
            .filter(|row| {
                let grants = grants_by_cell.get(&row.id).map_or(&[][..], Vec::as_slice);
                can_view_cell(auth, *row, Some(grants))
            })
            .map(|row| row.id)
            .collect();
        // a scoped admin grant is no admin: every matrix cell is private
        assert_eq!(
            expected.is_empty(),
            label == "scoped admin",
            "{label}: admits"
        );
        assert!(expected.len() < rows.len(), "{label}: refuses something");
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
    assert_eq!(
        query_cell_grant_list_for_cells(&client, &deleted)
            .await
            .unwrap()
            .len(),
        4,
        "the deleted cells kept their grants"
    );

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

/// One stated role-scope case for the SQL forms: the caller holds `member`
/// at `held`; the private cell another actor owns carries one role-shaped
/// grant. `names_caller` is whether the grant names the caller (its role, at
/// the held scope or any), `view` whether the cell reaches the caller.
struct SqlScopeCase {
    name: &'static str,
    held: Option<Uuid>,
    level: CellGrantLevel,
    role: &'static str,
    scope: Option<Uuid>,
    review_state: Option<&'static str>,
    names_caller: bool,
    view: bool,
}

/// The stated role-scope cases, each answer written out, against every SQL
/// form: `cell_list` in both shapes, `load_many_within` and a relation list
/// give the cell exactly when the case gives view; `grants_for_caller` returns
/// the grant exactly when it names the caller, whatever its level or the
/// cell's review marker. Mirrors the TS `cell_view_sql.role_scope.db.test.ts`.
#[tokio::test]
async fn role_scope_matching_as_stated_in_every_sql_form() {
    use CellGrantLevel::{Editor, Viewer};
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let caller_actor = seed_caller(&pool, "caller", &[]).await.actor.id;
    let client = pool.get().await.unwrap();
    let s = Some(Uuid::new_v4());
    let t = Some(Uuid::new_v4());
    let case = |name, held, level, role, scope, review_state, names_caller, view| SqlScopeCase {
        name,
        held,
        level,
        role,
        scope,
        review_state,
        names_caller,
        view,
    };
    let p = Some("pending");
    let cases = [
        case(
            "held S, viewer at S",
            s,
            Viewer,
            "member",
            s,
            None,
            true,
            true,
        ),
        case(
            "held S, editor at S",
            s,
            Editor,
            "member",
            s,
            None,
            true,
            true,
        ),
        case(
            "held S, viewer at T",
            s,
            Viewer,
            "member",
            t,
            None,
            false,
            false,
        ),
        case(
            "held S, editor at T",
            s,
            Editor,
            "member",
            t,
            None,
            false,
            false,
        ),
        case(
            "held S, viewer at any",
            s,
            Viewer,
            "member",
            None,
            None,
            true,
            true,
        ),
        case(
            "held S, editor at any",
            s,
            Editor,
            "member",
            None,
            None,
            true,
            true,
        ),
        case(
            "held global, viewer at S",
            None,
            Viewer,
            "member",
            s,
            None,
            false,
            false,
        ),
        case(
            "held global, editor at S",
            None,
            Editor,
            "member",
            s,
            None,
            false,
            false,
        ),
        case(
            "held global, viewer at any",
            None,
            Viewer,
            "member",
            None,
            None,
            true,
            true,
        ),
        case(
            "held global, editor at any",
            None,
            Editor,
            "member",
            None,
            None,
            true,
            true,
        ),
        case(
            "held S, other role viewer at S",
            s,
            Viewer,
            "other",
            s,
            None,
            false,
            false,
        ),
        case(
            "held S, other role editor at S",
            s,
            Editor,
            "other",
            s,
            None,
            false,
            false,
        ),
        case(
            "held global, other role editor at any",
            None,
            Editor,
            "other",
            None,
            None,
            false,
            false,
        ),
        case(
            "held S, other role viewer at any",
            s,
            Viewer,
            "other",
            None,
            None,
            false,
            false,
        ),
        case(
            "admitted, held S, viewer at S",
            s,
            Viewer,
            "member",
            s,
            Some("admitted"),
            true,
            true,
        ),
        case(
            "rejected, held S, editor at S",
            s,
            Editor,
            "member",
            s,
            Some("rejected"),
            true,
            false,
        ),
        case(
            "pending, held S, viewer at S",
            s,
            Viewer,
            "member",
            s,
            p,
            true,
            false,
        ),
        case(
            "pending, held S, editor at S",
            s,
            Editor,
            "member",
            s,
            p,
            true,
            true,
        ),
        case(
            "pending, held S, editor at T",
            s,
            Editor,
            "member",
            t,
            p,
            false,
            false,
        ),
        case(
            "pending, held global, editor at any",
            None,
            Editor,
            "member",
            None,
            p,
            true,
            true,
        ),
    ];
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
    for (i, c) in cases.iter().enumerate() {
        let cell = query_cell_create(
            &client,
            &json!({}),
            Some("note"),
            Some(CellVisibility::Private),
            None,
            None,
            None,
            c.review_state,
            None,
            Some(owner.actor.id),
        )
        .await
        .expect("create cell")
        .id;
        let grant = query_cell_grant_create(
            &client,
            cell,
            c.level,
            &CellGrantPrincipalInput::Role {
                role: c.role.to_owned(),
                scope_id: c.scope,
            },
            Some(owner.actor.id),
        )
        .await
        .expect("grant");
        query_cell_item_insert(&client, hub, &format!("p{i:03}"), cell)
            .await
            .unwrap();
        let caller = scoped_caller_ctx(caller_actor, &[(MEMBER_ROLE, c.held)]);
        let viewer = CellViewer::new(Some(&caller));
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
