//! PG-backed tests for how `cell.review_state` gates the `query_cell_list`
//! read arms — the SQL twin of `can_view_cell`'s review rule.
//!
//! A cell's effective audience is its visibility or grants **and** its
//! review admission (unreviewed or `admitted`): the public and `viewer`
//! grant arms of the general predicate and the `shared_with` semi-join
//! require it, an `editor` grant admits a `pending` cell too, and the owner
//! and admin arms don't consult it. The general predicate's steward arm (the
//! SQL twin of `can_steward_cell`) admits the owner of a live governing root
//! to the pending and rejected contributions under it — the review queue
//! — and the `shared_with` semi-join has no steward arm. A moderator of the
//! root — one of the registry's `moderator_roles` among the viewer's role
//! grants, scoped to the root — is admitted alike, and the arm agrees with
//! `can_steward_cell` cell for cell over the same grants. Mirrors the TS
//! `src/test/db/cell_queries.review.db.test.ts`.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

mod common;

use std::collections::HashSet;

use common::{fresh_db, seed_actor};
use fuz_auth::{
    AccountRow, ActorRow, GrantPath, RequestActorContext, RoleGrantRow, RoleRegistry, RoleSpec,
    ScopeAuthority, ScopeKindRegistry, ScopeKindSpec,
};
use fuz_cell::cell_access_sql::{
    CellViewer, CellViewerSqlParams, caller_role_grants_cte, cell_steward_sql,
};
use fuz_cell::cell_grant_queries::query_cell_grant_create;
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_proposal_queries::{
    CellProposalListParams, CellProposalOpen, query_cell_proposal_list, query_cell_proposal_open,
};
use fuz_cell::cell_queries::{
    CellListParams, query_cell_create, query_cell_delete, query_cell_for_viewer_with_review,
    query_cell_get, query_cell_list,
};
use fuz_cell::{
    CellProposalState, CellScopeExists, CellVisibility, can_steward_cell, can_view_cell,
    cell_review_admits_audience, cell_review_admits_editor, cell_review_is_stewardable,
    root_reviewer,
};
use serde_json::json;
use uuid::Uuid;

/// The review states tabled: unreviewed and the three markers (the
/// `cell_review_state_known` CHECK refuses any other).
const MODERATIONS: [Option<&str>; 4] = [None, Some("admitted"), Some("pending"), Some("rejected")];

const ROLE: &str = "member";

async fn list_ids(
    client: &deadpool_postgres::Object,
    params: &CellListParams<'_>,
) -> HashSet<Uuid> {
    query_cell_list(client, params)
        .await
        .expect("list")
        .iter()
        .map(|c| c.id)
        .collect()
}

/// One review state's four cells, all owned by the same author: a public
/// one, and private ones under a `viewer` actor grant, a `viewer` role grant,
/// and an `editor` actor grant.
struct Cells {
    review_state: Option<&'static str>,
    public: Uuid,
    actor_granted: Uuid,
    role_granted: Uuid,
    editor_granted: Uuid,
}

async fn seed_cells(
    client: &deadpool_postgres::Object,
    owner: Uuid,
    holder: Uuid,
    review_state: Option<&'static str>,
) -> Cells {
    let create = async |visibility| {
        query_cell_create(
            client,
            &json!({}),
            Some("post"),
            Some(visibility),
            None,
            None,
            None,
            review_state,
            None,
            Some(owner),
        )
        .await
        .expect("create")
        .id
    };
    let public = create(CellVisibility::Public).await;
    let actor_granted = create(CellVisibility::Private).await;
    let role_granted = create(CellVisibility::Private).await;
    let editor_granted = create(CellVisibility::Private).await;
    query_cell_grant_create(
        client,
        editor_granted,
        CellGrantLevel::Editor,
        &CellGrantPrincipalInput::Actor { actor_id: holder },
        Some(owner),
    )
    .await
    .expect("editor grant");
    query_cell_grant_create(
        client,
        actor_granted,
        CellGrantLevel::Viewer,
        &CellGrantPrincipalInput::Actor { actor_id: holder },
        Some(owner),
    )
    .await
    .expect("actor grant");
    query_cell_grant_create(
        client,
        role_granted,
        CellGrantLevel::Viewer,
        &CellGrantPrincipalInput::Role {
            role: ROLE.to_owned(),
            scope_id: None,
        },
        Some(owner),
    )
    .await
    .expect("role grant");
    Cells {
        review_state,
        public,
        actor_granted,
        role_granted,
        editor_granted,
    }
}

#[tokio::test]
async fn list_gates_the_public_and_grant_arms_on_review() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let stranger = seed_actor(&pool, "stranger").await;
    let holder = seed_actor(&pool, "holder").await;
    let role_holder = seed_actor(&pool, "role_holder").await;

    let mut all = Vec::new();
    for review_state in MODERATIONS {
        all.push(seed_cells(&client, owner, holder, review_state).await);
    }

    let viewer = |actor: Option<Uuid>| CellListParams {
        viewer: actor.map_or(CellViewer::Anonymous, |a| CellViewer::for_actor(a, [])),
        limit: 500,
        ..Default::default()
    };
    let as_role_holder = || CellViewer::for_actor(role_holder, [(ROLE, None)]);
    let anon = list_ids(&client, &viewer(None)).await;
    let strangers = list_ids(&client, &viewer(Some(stranger))).await;
    let holders = list_ids(&client, &viewer(Some(holder))).await;
    let role_holders = list_ids(
        &client,
        &CellListParams {
            viewer: as_role_holder(),
            ..viewer(None)
        },
    )
    .await;
    let owners = list_ids(&client, &viewer(Some(owner))).await;
    let admins = list_ids(
        &client,
        &CellListParams {
            viewer: CellViewer::Unrestricted,
            ..viewer(None)
        },
    )
    .await;
    let shared_with_holder = list_ids(
        &client,
        &CellListParams {
            shared_with_caller_only: true,
            ..viewer(Some(holder))
        },
    )
    .await;
    let shared_with_role_holder = list_ids(
        &client,
        &CellListParams {
            shared_with_caller_only: true,
            viewer: as_role_holder(),
            ..viewer(None)
        },
    )
    .await;

    for cells in &all {
        let admitted = cell_review_admits_audience(cells.review_state);
        let editor_admitted = cell_review_admits_editor(cells.review_state);
        let m = cells.review_state;
        assert_eq!(anon.contains(&cells.public), admitted, "anon public {m:?}");
        assert_eq!(
            strangers.contains(&cells.public),
            admitted,
            "stranger public {m:?}"
        );
        assert!(
            !strangers.contains(&cells.actor_granted),
            "stranger granted {m:?}"
        );
        assert_eq!(
            holders.contains(&cells.actor_granted),
            admitted,
            "actor grant holder {m:?}"
        );
        assert_eq!(
            role_holders.contains(&cells.role_granted),
            admitted,
            "role grant holder {m:?}"
        );
        assert_eq!(
            shared_with_holder.contains(&cells.actor_granted),
            admitted,
            "shared_with actor grant {m:?}"
        );
        assert_eq!(
            shared_with_role_holder.contains(&cells.role_granted),
            admitted,
            "shared_with role grant {m:?}"
        );
        assert_eq!(
            holders.contains(&cells.editor_granted),
            editor_admitted,
            "editor grant holder {m:?}"
        );
        assert_eq!(
            shared_with_holder.contains(&cells.editor_granted),
            editor_admitted,
            "shared_with editor grant {m:?}"
        );
        assert!(
            !strangers.contains(&cells.editor_granted),
            "stranger editor-granted {m:?}"
        );
        for id in [
            cells.public,
            cells.actor_granted,
            cells.role_granted,
            cells.editor_granted,
        ] {
            assert!(owners.contains(&id), "owner reads own {m:?}");
            assert!(admins.contains(&id), "admin reads {m:?}");
        }
    }
}

/// Create a private cell owned by `owner`, under `tree = (parent, root)`.
async fn create_in_tree(
    client: &deadpool_postgres::Object,
    owner: Uuid,
    kind: &str,
    tree: Option<(Uuid, Uuid)>,
    review_state: Option<&str>,
) -> Uuid {
    query_cell_create(
        client,
        &json!({}),
        Some(kind),
        Some(CellVisibility::Private),
        None,
        tree.map(|(parent, _)| parent),
        tree.map(|(_, root)| root),
        review_state,
        None,
        Some(owner),
    )
    .await
    .expect("create")
    .id
}

#[tokio::test]
async fn list_steward_arm_admits_the_root_owner_to_pending_and_rejected() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let root_owner = seed_actor(&pool, "root_owner").await;
    let other_root_owner = seed_actor(&pool, "other_root_owner").await;
    let author = seed_actor(&pool, "author").await;
    let commenter = seed_actor(&pool, "commenter").await;
    let stranger = seed_actor(&pool, "stranger").await;

    let root = create_in_tree(&client, root_owner, "forum", None, None).await;
    create_in_tree(&client, other_root_owner, "forum", None, None).await;
    let mut posts = Vec::new();
    for review_state in MODERATIONS {
        let post = create_in_tree(&client, author, "post", Some((root, root)), review_state).await;
        posts.push((review_state, post));
    }
    let pending_post = posts
        .iter()
        .find(|(m, _)| *m == Some("pending"))
        .expect("a pending post")
        .1;
    // Nested: another author's pending comment under the pending post — its
    // governing root is the forum, so the forum's owner stewards it and the
    // post's author does not.
    let comment = create_in_tree(
        &client,
        commenter,
        "comment",
        Some((pending_post, root)),
        Some("pending"),
    )
    .await;

    let viewer = |actor: Uuid| CellListParams {
        viewer: CellViewer::for_actor(actor, []),
        root_id: Some(root),
        limit: 500,
        ..Default::default()
    };
    let root_owners = list_ids(&client, &viewer(root_owner)).await;
    for (review_state, post) in &posts {
        // An admitted or unreviewed contribution narrowed to private is not
        // stewarded — it reads like any cell its author narrowed.
        assert_eq!(
            root_owners.contains(post),
            cell_review_is_stewardable(*review_state),
            "root owner {review_state:?}"
        );
    }
    assert!(
        root_owners.contains(&comment),
        "root owner reads a nested pending comment"
    );
    assert!(
        list_ids(&client, &viewer(other_root_owner))
            .await
            .is_empty(),
        "another root's owner stewards nothing here"
    );
    assert!(
        list_ids(&client, &viewer(stranger)).await.is_empty(),
        "stranger"
    );
    let authors = list_ids(&client, &viewer(author)).await;
    assert!(
        !authors.contains(&comment),
        "a post's author is not the steward of a comment under it"
    );
    assert_eq!(
        authors.len(),
        posts.len(),
        "the author reads their own posts"
    );

    let queue = list_ids(
        &client,
        &CellListParams {
            review_state: Some("pending"),
            ..viewer(root_owner)
        },
    )
    .await;
    assert_eq!(
        queue,
        HashSet::from([pending_post, comment]),
        "the review_state queue"
    );
    let shared = list_ids(
        &client,
        &CellListParams {
            shared_with_caller_only: true,
            ..viewer(root_owner)
        },
    )
    .await;
    assert!(shared.is_empty(), "shared_with has no steward arm");

    // A tombstoned root stewards nothing; its contributions stay live.
    assert!(
        query_cell_delete(&client, root, Some(root_owner))
            .await
            .expect("delete root")
    );
    assert!(
        list_ids(&client, &viewer(root_owner)).await.is_empty(),
        "no steward arm under a deleted root"
    );
    assert_eq!(
        list_ids(&client, &viewer(author)).await.len(),
        posts.len(),
        "the author still reads their own posts"
    );
}

const MODERATOR_ROLE: &str = "moderator";

/// A caller of the moderator agreement table: its label, its grants as
/// `(role, scope_id)` pairs, and how many of the cells the arm admits.
type Caller<'a> = (&'a str, Vec<(&'a str, Option<Uuid>)>, usize);

/// An actor holding `grants` as `(role, scope_id)` pairs — what the request's
/// loader would have read (active grants only).
fn ctx_with(actor_id: Uuid, grants: &[(&str, Option<Uuid>)]) -> RequestActorContext {
    let account_id = Uuid::new_v4();
    RequestActorContext {
        account: AccountRow {
            id: account_id,
            username: "moderator".to_owned(),
        },
        actor: ActorRow {
            id: actor_id,
            account_id,
            name: "moderator".to_owned(),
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

#[tokio::test]
async fn list_steward_arm_admits_a_moderator_as_can_steward_cell_does() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let roles = RoleRegistry::with_scope_kinds(
        vec![
            RoleSpec::new(ROLE, vec![GrantPath::Admin]).applicable_scope_kinds(["space"]),
            RoleSpec::new(MODERATOR_ROLE, vec![GrantPath::Admin])
                .applicable_scope_kinds(["space"])
                .scope_authority(ScopeAuthority::Moderator),
        ],
        ScopeKindRegistry::new(vec![ScopeKindSpec::new(
            "space",
            CellScopeExists::new("forum"),
        )])
        .expect("valid kinds"),
    )
    .expect("valid registry");
    let root_owner = seed_actor(&pool, "mst_root_owner").await;
    let author = seed_actor(&pool, "mst_author").await;
    let moderator = seed_actor(&pool, "mst_moderator").await;

    let root_a = create_in_tree(&client, root_owner, "forum", None, None).await;
    let root_b = create_in_tree(&client, root_owner, "forum", None, None).await;
    // a root with no owner is moderatable
    let root_system = query_cell_create(
        &client,
        &json!({}),
        Some("forum"),
        Some(CellVisibility::Private),
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("create")
    .id;
    let mut cells = Vec::new();
    let mut a_stewardable = HashSet::new();
    for root in [root_a, root_b, root_system] {
        for review_state in MODERATIONS {
            let id =
                create_in_tree(&client, author, "post", Some((root, root)), review_state).await;
            if root == root_a && cell_review_is_stewardable(review_state) {
                a_stewardable.insert(id);
            }
            cells.push(id);
        }
    }

    let callers: [Caller<'_>; 6] = [
        ("moderator of A", vec![(MODERATOR_ROLE, Some(root_a))], 2),
        (
            "moderator of the ownerless root",
            vec![(MODERATOR_ROLE, Some(root_system))],
            2,
        ),
        ("moderator of B", vec![(MODERATOR_ROLE, Some(root_b))], 2),
        ("a global grant row", vec![(MODERATOR_ROLE, None)], 0),
        (
            "a role with no scope authority",
            vec![(ROLE, Some(root_a))],
            0,
        ),
        ("no grant", vec![], 0),
    ];
    for (label, grants, count) in callers {
        let auth = ctx_with(moderator, &grants);
        let listed = list_ids(
            &client,
            &CellListParams {
                ids: Some(&cells),
                viewer: CellViewer::new(Some(&auth)),
                moderator_roles: roles.moderator_roles(),
                limit: 500,
                ..Default::default()
            },
        )
        .await;
        let mut admitted = HashSet::new();
        for id in &cells {
            let row = query_cell_get(&client, *id)
                .await
                .expect("get")
                .expect("live");
            let root = query_cell_get(&client, row.root_id.expect("a contribution"))
                .await
                .expect("get root")
                .expect("live root");
            if can_view_cell(Some(&auth), &row, Some(&[]))
                || can_steward_cell(Some(&auth), &row, &root, &roles)
            {
                admitted.insert(*id);
            }
        }
        assert_eq!(
            listed, admitted,
            "{label}: the SQL arm agrees with the predicate"
        );
        assert_eq!(listed.len(), count, "{label}");
    }

    let auth = ctx_with(moderator, &[(MODERATOR_ROLE, Some(root_a))]);
    let by_a = list_ids(
        &client,
        &CellListParams {
            ids: Some(&cells),
            viewer: CellViewer::new(Some(&auth)),
            moderator_roles: roles.moderator_roles(),
            limit: 500,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(by_a, a_stewardable, "A's pending and rejected posts");
    // without the registry's moderator roles the arm admits no moderator
    let none = list_ids(
        &client,
        &CellListParams {
            ids: Some(&cells),
            viewer: CellViewer::new(Some(&auth)),
            limit: 500,
            ..Default::default()
        },
    )
    .await;
    assert!(none.is_empty(), "no moderator roles");
}

/// The registry the review-read tests read moderator roles from: `ROLE`
/// with no scope authority, `MODERATOR_ROLE` a moderator, both on `space`.
fn moderator_registry() -> RoleRegistry {
    RoleRegistry::with_scope_kinds(
        vec![
            RoleSpec::new(ROLE, vec![GrantPath::Admin]).applicable_scope_kinds(["space"]),
            RoleSpec::new(MODERATOR_ROLE, vec![GrantPath::Admin])
                .applicable_scope_kinds(["space"])
                .scope_authority(ScopeAuthority::Moderator),
        ],
        ScopeKindRegistry::new(vec![ScopeKindSpec::new(
            "space",
            CellScopeExists::new("forum"),
        )])
        .expect("valid kinds"),
    )
    .expect("valid registry")
}

/// The one read's review answers agree with the in-memory predicates, cell
/// for cell: `reviewer` with `root_reviewer` (any cell read as a root) and
/// `steward` with `can_steward_cell` under the cell's governing root, over
/// roots owned and ownerless and every review marker on their contributions,
/// for an owner, an author, moderators scoped and global, an admin, a
/// stranger and anonymous. Holds the SQL forms to the predicates until the
/// predicates go.
#[tokio::test]
async fn the_one_read_reviews_as_the_predicates_do() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let roles = moderator_registry();
    let root_owner = seed_actor(&pool, "ror_root_owner").await;
    let author = seed_actor(&pool, "ror_author").await;
    let moderator = seed_actor(&pool, "ror_moderator").await;
    let admin = seed_actor(&pool, "ror_admin").await;
    let stranger = seed_actor(&pool, "ror_stranger").await;

    let root_a = create_in_tree(&client, root_owner, "forum", None, None).await;
    let root_b = create_in_tree(&client, root_owner, "forum", None, None).await;
    let root_system = query_cell_create(
        &client,
        &json!({}),
        Some("forum"),
        Some(CellVisibility::Private),
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("create")
    .id;
    let mut cells = vec![root_a, root_b, root_system];
    for root in [root_a, root_b, root_system] {
        for review_state in MODERATIONS {
            cells.push(
                create_in_tree(&client, author, "post", Some((root, root)), review_state).await,
            );
        }
    }

    let contexts = [
        ("root owner", Some(ctx_with(root_owner, &[]))),
        ("author", Some(ctx_with(author, &[]))),
        (
            "moderator of A",
            Some(ctx_with(moderator, &[(MODERATOR_ROLE, Some(root_a))])),
        ),
        (
            "moderator of the ownerless root",
            Some(ctx_with(moderator, &[(MODERATOR_ROLE, Some(root_system))])),
        ),
        (
            "a global moderator grant row",
            Some(ctx_with(moderator, &[(MODERATOR_ROLE, None)])),
        ),
        (
            "a role with no scope authority",
            Some(ctx_with(moderator, &[(ROLE, Some(root_a))])),
        ),
        (
            "admin",
            Some(ctx_with(admin, &[(fuz_auth::ROLE_ADMIN, None)])),
        ),
        ("stranger", Some(ctx_with(stranger, &[]))),
        ("anonymous", None),
    ];
    let mut stewards = 0;
    for (label, ctx) in &contexts {
        let auth = ctx.as_ref();
        for id in &cells {
            let row = query_cell_get(&client, *id)
                .await
                .expect("get")
                .expect("live");
            let read =
                query_cell_for_viewer_with_review(&client, auth, *id, roles.moderator_roles())
                    .await
                    .expect("one read")
                    .expect("a live cell has a row");
            assert_eq!(
                read.reviewer,
                root_reviewer(auth, &row, &roles),
                "{label}: the reviewer of {:?} {:?}",
                row.kind,
                row.review_state
            );
            let steward = match row.root_id {
                Some(root_id) => {
                    let root = query_cell_get(&client, root_id)
                        .await
                        .expect("get root")
                        .expect("live root");
                    can_steward_cell(auth, &row, &root, &roles)
                }
                None => false,
            };
            assert_eq!(
                read.steward, steward,
                "{label}: the steward arm on {:?} {:?}",
                row.kind, row.review_state
            );
            if steward {
                stewards += 1;
            }
        }
    }
    assert!(stewards > 0, "the domain has stewards");
}

/// The steward column is NULL, not false, for a contribution with no review
/// marker under a root the caller reviews (`NULL IN (…)` is NULL), and the
/// one read decodes it as not a steward rather than failing.
#[tokio::test]
async fn an_unreviewed_contribution_reads_as_no_steward() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let roles = moderator_registry();
    let root_owner = seed_actor(&pool, "usn_root_owner").await;
    let author = seed_actor(&pool, "usn_author").await;
    let root = create_in_tree(&client, root_owner, "forum", None, None).await;
    let post = create_in_tree(&client, author, "post", Some((root, root)), None).await;
    let owner_ctx = ctx_with(root_owner, &[]);

    let viewer = CellViewer::new(Some(&owner_ctx));
    let [is_admin, actor_id, viewer_roles, scope_ids] = viewer.sql_params();
    let sql = format!(
        "WITH {cte} SELECT {steward} FROM cell c WHERE c.id = $1",
        cte = caller_role_grants_cte("$4", "$5"),
        steward = cell_steward_sql(
            "c",
            CellViewerSqlParams {
                is_admin: "$2",
                actor_id: "$3",
            },
            "$6",
        ),
    );
    let moderator_roles = roles.moderator_roles();
    let raw: Option<bool> = client
        .query_one(
            &sql,
            &[
                &post,
                is_admin,
                actor_id,
                viewer_roles,
                scope_ids,
                &moderator_roles,
            ],
        )
        .await
        .expect("steward column")
        .get(0);
    assert_eq!(raw, None, "the arm is NULL here, not false");

    let read = query_cell_for_viewer_with_review(&client, Some(&owner_ctx), post, moderator_roles)
        .await
        .expect("one read")
        .expect("a live cell has a row");
    assert!(!read.steward, "NULL reads as no steward");
}

/// The `cell_review_state_known` CHECK: a marker outside the three (the
/// retired `approved` included) is refused; each of the three and `NULL`
/// write.
#[tokio::test]
async fn the_review_state_check_refuses_an_unknown_marker() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let cell = create_in_tree(&client, owner, "post", None, Some("admitted")).await;
    let set = async |sql: &str| {
        client
            .execute(&format!("UPDATE cell SET {sql} WHERE id = $1"), &[&cell])
            .await
    };
    for sql in [
        "review_state = 'approved'",
        "review_state = ''",
        "review_state = 'Admitted'",
    ] {
        let error = set(sql).await.expect_err(sql);
        let db_error = error.as_db_error().expect(sql);
        assert_eq!(
            db_error.constraint(),
            Some("cell_review_state_known"),
            "{sql}"
        );
    }
    for sql in [
        "review_state = 'pending'",
        "review_state = 'rejected'",
        "review_state = 'admitted'",
        "review_state = NULL",
    ] {
        set(sql).await.expect(sql);
    }
}

/// The review record's own CHECKs: no negative revision on a cell, a
/// proposal or a decision, a proposal's `ops` is a JSON array, and a
/// decision's `reason` is at most 2000 characters.
#[tokio::test]
async fn the_review_record_checks_refuse_malformed_rows() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let root = create_in_tree(&client, owner, "forum", None, None).await;
    let cell = create_in_tree(&client, owner, "post", Some((root, root)), Some("admitted")).await;
    let refused = async |sql: &str, constraint: &str| {
        let error = client
            .execute(sql, &[&cell, &root, &owner])
            .await
            .expect_err(sql);
        assert_eq!(
            error.as_db_error().expect(sql).constraint(),
            Some(constraint),
            "{sql}"
        );
    };
    refused(
        "UPDATE cell SET revision = -1 WHERE id = $1 AND $2::uuid IS NOT NULL AND $3::uuid IS NOT NULL",
        "cell_revision_nonnegative",
    )
    .await;
    let proposal = |base: &str, revision: &str, ops: &str| {
        format!(
            "INSERT INTO cell_proposal (cell_id, root_id, created_by, base_revision, revision, ops, state)
             VALUES ($1, $2, $3, {base}, {revision}, '{ops}'::jsonb, 'open')"
        )
    };
    refused(
        &proposal("-1", "0", "[]"),
        "cell_proposal_base_revision_nonnegative",
    )
    .await;
    refused(
        &proposal("0", "-1", "[]"),
        "cell_proposal_revision_nonnegative",
    )
    .await;
    refused(&proposal("0", "0", "{}"), "cell_proposal_ops_array").await;
    refused(&proposal("0", "0", "1"), "cell_proposal_ops_array").await;
    let decision = |revision: &str, reason: &str| {
        format!(
            "INSERT INTO cell_review_decision (cell_id, decided_by, verdict, reason, decided_revision)
             SELECT $1, $3, 'admit', {reason}, {revision} WHERE $2::uuid IS NOT NULL"
        )
    };
    refused(
        &decision("-1", "NULL"),
        "cell_review_decision_revision_nonnegative",
    )
    .await;
    refused(
        &decision("0", &format!("'{}'", "x".repeat(2001))),
        "cell_review_decision_reason_length",
    )
    .await;
    client
        .execute(
            &decision("0", &format!("'{}'", "é".repeat(2000))),
            &[&cell, &root, &owner],
        )
        .await
        .expect("a reason at the bound writes");
    client
        .execute(&proposal("0", "0", "[]"), &[&cell, &root, &owner])
        .await
        .expect("an empty op list writes");
}

/// `query_cell_proposal_list` lists another actor's proposal only to a
/// reviewer of its root: its manager, or a moderator, "an active grant of a
/// role with `scope_authority: 'moderator'` scoped to the root". A role with
/// no scope authority held at the root, `member` or a scoped `admin` row,
/// lists none; the moderator role held there is the control. Mirrors the TS
/// `src/test/db/cell_proposal_queries.list.db.test.ts`.
#[tokio::test]
async fn proposal_list_needs_a_moderator_role_at_the_root() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let root_owner = seed_actor(&pool, "pl_root_owner").await;
    let author = seed_actor(&pool, "pl_author").await;
    let caller = seed_actor(&pool, "pl_caller").await;
    let root = create_in_tree(&client, root_owner, "forum", None, None).await;
    let contribution = create_in_tree(
        &client,
        author,
        "post",
        Some((root, root)),
        Some("admitted"),
    )
    .await;
    let proposal = query_cell_proposal_open(
        &client,
        CellProposalOpen {
            cell_id: contribution,
            root_id: root,
            created_by: author,
            base_revision: 0,
            op: &json!({}),
        },
    )
    .await
    .expect("open proposal");
    let moderator_roles = [MODERATOR_ROLE.to_owned()];
    for (role, want) in [
        (ROLE, vec![]),
        (fuz_auth::ROLE_ADMIN, vec![]),
        (MODERATOR_ROLE, vec![proposal.id]),
    ] {
        let ctx = ctx_with(caller, &[(role, Some(root))]);
        let listed: Vec<Uuid> = query_cell_proposal_list(
            &client,
            &CellProposalListParams {
                viewer: CellViewer::new(Some(&ctx)),
                moderator_roles: &moderator_roles,
                cell_id: None,
                root_id: None,
                state: CellProposalState::Open,
                limit: 100,
                offset: 0,
            },
        )
        .await
        .expect("list")
        .iter()
        .map(|p| p.id)
        .collect();
        assert_eq!(listed, want, "{role} at the root");
    }
}
