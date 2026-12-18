//! `query_cell_for_viewer` and `query_cell_for_viewer_with_review`, the one
//! read every cell gate decides on, held to the statement of who reaches a
//! cell by expectations written out from it: the level by review marker and
//! caller, a system cell, a scoped `admin` row, a root's reviewer and the
//! steward arm.
//!
//! These are the cases a comparison could share a mistake on, and the read's
//! own shape: a missing and a deleted id answer `None`, a hidden one its row
//! at [`CellAccess::None`]. Mirrors the TS
//! `src/test/db/cell_queries.for_viewer.db.test.ts`.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

mod common;

use common::{fresh_db, seed_actor};
use fuz_auth::{
    AccountRow, ActorRow, GrantPath, ROLE_ADMIN, RequestActorContext, RoleGrantRow, RoleRegistry,
    RoleSpec, ScopeAuthority, ScopeKindRegistry, ScopeKindSpec,
};
use fuz_cell::cell_grant_queries::query_cell_grant_create;
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_queries::{
    query_cell_create, query_cell_delete, query_cell_for_viewer, query_cell_for_viewer_with_review,
};
use fuz_cell::{CellAccess, CellScopeExists, CellVisibility, RootReviewer};
use serde_json::json;
use uuid::Uuid;

/// Every marker the column admits (`cell_review_state_known`).
const REVIEW_STATES: [Option<&str>; 4] =
    [None, Some("admitted"), Some("pending"), Some("rejected")];

const MEMBER: &str = "member";
const MODERATOR: &str = "moderator";

/// A registry with a moderator role at the cell-backed `space` kind, and a
/// role with no scope authority.
fn roles() -> RoleRegistry {
    RoleRegistry::with_scope_kinds(
        vec![
            RoleSpec::new(MODERATOR, vec![GrantPath::Admin])
                .applicable_scope_kinds(["space"])
                .scope_authority(ScopeAuthority::Moderator),
            RoleSpec::new(MEMBER, vec![GrantPath::Admin]).applicable_scope_kinds(["space"]),
        ],
        ScopeKindRegistry::new(vec![ScopeKindSpec::new(
            "space",
            CellScopeExists::new("forum"),
        )])
        .expect("valid kinds"),
    )
    .expect("valid registry")
}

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

/// A cell owned by `created_by`: a `forum` root, or a `post` under `root_id`.
async fn create(
    client: &deadpool_postgres::Object,
    created_by: Option<Uuid>,
    visibility: CellVisibility,
    review_state: Option<&str>,
    root_id: Option<Uuid>,
) -> Uuid {
    query_cell_create(
        client,
        &json!({}),
        Some(if root_id.is_some() { "post" } else { "forum" }),
        Some(visibility),
        None,
        root_id,
        root_id,
        review_state,
        None,
        created_by,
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

/// The caller's level on `id`, asserting the read finds the row.
async fn access_of(
    client: &deadpool_postgres::Object,
    auth: Option<&RequestActorContext>,
    id: Uuid,
) -> CellAccess {
    query_cell_for_viewer(client, auth, id)
        .await
        .expect("one read")
        .expect("a live cell is read")
        .access
}

/// The caller's reviewer and steward answers on `id`, with `moderator_roles`;
/// `None` when the read finds no live row.
async fn review_of(
    client: &deadpool_postgres::Object,
    auth: Option<&RequestActorContext>,
    id: Uuid,
    moderator_roles: &[String],
) -> Option<(Option<RootReviewer>, bool)> {
    query_cell_for_viewer_with_review(client, auth, id, moderator_roles)
        .await
        .expect("one read")
        .map(|read| (read.reviewer, read.steward))
}

#[tokio::test]
async fn a_missing_and_a_deleted_id_read_none_a_hidden_one_its_row_at_none() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let roles = roles();
    let owner = seed_actor(&pool, "fv_owner").await;
    let stranger = seed_actor(&pool, "fv_stranger").await;
    let hidden = create(&client, Some(owner), CellVisibility::Private, None, None).await;
    let deleted = create(&client, Some(owner), CellVisibility::Public, None, None).await;
    assert!(
        query_cell_delete(&client, deleted, Some(owner))
            .await
            .expect("delete")
    );
    let viewer = ctx(stranger, &[]);
    let read = async |auth: &RequestActorContext, id| {
        query_cell_for_viewer(&client, Some(auth), id)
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
    assert!(
        review_of(&client, Some(&owner_view), deleted, roles.moderator_roles())
            .await
            .is_none(),
        "owner's deleted, with review"
    );
    let found = read(&viewer, hidden)
        .await
        .expect("a hidden cell has a row");
    assert_eq!(found.cell.id, hidden);
    assert_eq!(found.access, CellAccess::None);
}

#[tokio::test]
async fn the_level_by_review_marker_and_caller() {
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
    for review_state in REVIEW_STATES {
        for visibility in [CellVisibility::Public, CellVisibility::Private] {
            let m = format!("{visibility:?} {review_state:?}");
            // an audience: unreviewed or admitted; an editor: every marker but rejected
            let audience = matches!(review_state, None | Some("admitted"));
            let editor = review_state != Some("rejected");
            let viewers = create(&client, Some(owner), visibility, review_state, None).await;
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
            let editors = create(&client, Some(owner), visibility, review_state, None).await;
            grant(
                &client,
                editors,
                CellGrantLevel::Editor,
                role_principal(MEMBER),
            )
            .await;
            let as_public = if visibility == CellVisibility::Public && audience {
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
            let by_grant = if audience {
                CellAccess::View
            } else {
                as_public
            };
            assert_eq!(
                access_of(&client, Some(&holder_ctx), viewers).await,
                by_grant,
                "actor grant {m}"
            );
            assert_eq!(
                access_of(&client, Some(&role_ctx), viewers).await,
                by_grant,
                "role grant {m}"
            );
            // an editor grant edits, and reads what it edits, while its marker admits an editor
            assert_eq!(
                access_of(&client, Some(&role_ctx), editors).await,
                if editor { CellAccess::Edit } else { as_public },
                "role editor grant {m}"
            );
        }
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
        let cell = create(&client, Some(owner), CellVisibility::Private, None, None).await;
        grant(&client, cell, CellGrantLevel::Viewer, viewer.clone()).await;
        grant(&client, cell, CellGrantLevel::Editor, editor).await;
        assert_eq!(
            access_of(&client, Some(&auth), cell).await,
            CellAccess::View,
            "{label}"
        );
        // the control: the caller's own grant at editor edits
        let control = create(&client, Some(owner), CellVisibility::Private, None, None).await;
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
        // every marker an editor grant gives view on
        for review_state in [None, Some("admitted"), Some("pending")] {
            let m = format!("{label}, review {review_state:?}");
            let system = create(&client, None, CellVisibility::Private, review_state, None).await;
            grant(&client, system, CellGrantLevel::Editor, principal.clone()).await;
            assert_eq!(
                access_of(&client, Some(&auth), system).await,
                CellAccess::View,
                "{m}: system"
            );
            // the control: the same grant edits an owned cell
            let owned = create(
                &client,
                Some(owner),
                CellVisibility::Private,
                review_state,
                None,
            )
            .await;
            grant(&client, owned, CellGrantLevel::Editor, principal.clone()).await;
            assert_eq!(
                access_of(&client, Some(&auth), owned).await,
                CellAccess::Edit,
                "{m}: owned"
            );
        }
    }
    let admin = ctx(caller, &[(ROLE_ADMIN, None)]);
    let system = create(&client, None, CellVisibility::Private, None, None).await;
    assert_eq!(
        access_of(&client, Some(&admin), system).await,
        CellAccess::Manage
    );
}

#[tokio::test]
async fn a_scoped_admin_row_is_no_admin_no_bypass_and_no_reviewer_of_its_root() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let roles = roles();
    let moderator_roles = roles.moderator_roles();
    let owner = seed_actor(&pool, "sa_owner").await;
    let caller = seed_actor(&pool, "sa_caller").await;
    let root = create(&client, Some(owner), CellVisibility::Public, None, None).await;
    let scoped = ctx(caller, &[(ROLE_ADMIN, Some(root))]);
    let global = ctx(caller, &[(ROLE_ADMIN, None)]);
    let private_cell = create(&client, Some(owner), CellVisibility::Private, None, None).await;
    let system_public = create(&client, None, CellVisibility::Public, None, None).await;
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
    assert_eq!(
        review_of(&client, Some(&scoped), root, moderator_roles).await,
        Some((None, false))
    );
    assert_eq!(
        review_of(&client, Some(&global), root, moderator_roles).await,
        Some((Some(RootReviewer::Manager), false))
    );
    let moderator = ctx(caller, &[(MODERATOR, Some(root))]);
    for review_state in ["pending", "rejected"] {
        let post = create(
            &client,
            Some(owner),
            CellVisibility::Private,
            Some(review_state),
            Some(root),
        )
        .await;
        let steward = async |auth| {
            review_of(&client, Some(auth), post, moderator_roles)
                .await
                .expect("a live post")
                .1
        };
        assert!(!steward(&scoped).await, "{review_state}");
        // the control: a moderator at the root stewards it
        assert!(steward(&moderator).await, "{review_state}: control");
    }
}

#[tokio::test]
async fn a_manager_is_the_root_owner_or_a_global_admin_a_moderator_manages_nothing() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let roles = roles();
    let moderator_roles = roles.moderator_roles();
    let root_owner = seed_actor(&pool, "rv_root_owner").await;
    let moderator = seed_actor(&pool, "rv_moderator").await;
    let admin = seed_actor(&pool, "rv_admin").await;
    let root = create(
        &client,
        Some(root_owner),
        CellVisibility::Public,
        None,
        None,
    )
    .await;
    let other_root = create(
        &client,
        Some(root_owner),
        CellVisibility::Public,
        None,
        None,
    )
    .await;
    let reviewer = async |auth: Option<&RequestActorContext>, id| {
        review_of(&client, auth, id, moderator_roles)
            .await
            .expect("a live root")
            .0
    };
    assert_eq!(
        reviewer(Some(&ctx(root_owner, &[])), root).await,
        Some(RootReviewer::Manager),
        "owner"
    );
    assert_eq!(
        reviewer(Some(&ctx(admin, &[(ROLE_ADMIN, None)])), root).await,
        Some(RootReviewer::Manager),
        "admin"
    );
    assert_eq!(
        reviewer(Some(&ctx(root_owner, &[(MODERATOR, Some(root))])), root).await,
        Some(RootReviewer::Manager),
        "owner moderator"
    );
    let moderating = ctx(moderator, &[(MODERATOR, Some(root))]);
    assert_eq!(
        reviewer(Some(&moderating), root).await,
        Some(RootReviewer::Moderator),
        "moderator"
    );
    assert_eq!(
        access_of(&client, Some(&moderating), root).await,
        CellAccess::View,
        "never manages"
    );
    assert_eq!(reviewer(None, root).await, None, "anon");
    assert_eq!(
        reviewer(Some(&moderating), other_root).await,
        None,
        "another root"
    );
    for (label, held) in [
        ("another root", (MODERATOR, Some(other_root))),
        ("a global grant row", (MODERATOR, None)),
        ("a role with no scope authority", (MEMBER, Some(root))),
    ] {
        assert_eq!(
            reviewer(Some(&ctx(moderator, &[held])), root).await,
            None,
            "{label}"
        );
    }
    // a registry with no moderator role
    assert_eq!(
        review_of(&client, Some(&moderating), root, &[])
            .await
            .expect("a live root")
            .0,
        None,
        "no moderator roles"
    );
    // a deleted root is read by no one
    assert!(
        query_cell_delete(&client, root, Some(root_owner))
            .await
            .expect("delete")
    );
    assert_eq!(
        review_of(&client, Some(&ctx(root_owner, &[])), root, moderator_roles).await,
        None,
        "a deleted root"
    );
    assert_eq!(
        review_of(&client, Some(&moderating), root, moderator_roles).await,
        None,
        "a deleted root, its moderator"
    );
}

#[tokio::test]
async fn a_null_owner_root_is_moderatable() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let roles = roles();
    let moderator = seed_actor(&pool, "nr_moderator").await;
    let stranger = seed_actor(&pool, "nr_stranger").await;
    let root = create(&client, None, CellVisibility::Public, None, None).await;
    let moderating = ctx(moderator, &[(MODERATOR, Some(root))]);
    assert_eq!(
        review_of(&client, Some(&moderating), root, roles.moderator_roles())
            .await
            .expect("a live root")
            .0,
        Some(RootReviewer::Moderator)
    );
    assert_eq!(
        review_of(
            &client,
            Some(&ctx(stranger, &[])),
            root,
            roles.moderator_roles()
        )
        .await
        .expect("a live root")
        .0,
        None
    );
}

#[tokio::test]
async fn the_steward_arm_a_reviewer_of_the_live_root_on_a_pending_or_rejected_contribution() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let roles = roles();
    let moderator_roles = roles.moderator_roles();
    let root_owner = seed_actor(&pool, "sw_root_owner").await;
    let author = seed_actor(&pool, "sw_author").await;
    let holder = seed_actor(&pool, "sw_holder").await;
    let stranger = seed_actor(&pool, "sw_stranger").await;
    let moderator = seed_actor(&pool, "sw_moderator").await;
    let admin = seed_actor(&pool, "sw_admin").await;
    let root = create(
        &client,
        Some(root_owner),
        CellVisibility::Public,
        None,
        None,
    )
    .await;
    let other_root = create(
        &client,
        Some(root_owner),
        CellVisibility::Public,
        None,
        None,
    )
    .await;
    let root_owner_ctx = ctx(root_owner, &[]);
    let author_ctx = ctx(author, &[]);
    let holder_ctx = ctx(holder, &[]);
    for review_state in REVIEW_STATES {
        let m = format!("{review_state:?}");
        let stewardable = matches!(review_state, Some("pending" | "rejected"));
        let audience = matches!(review_state, None | Some("admitted"));
        let post = create(
            &client,
            Some(author),
            CellVisibility::Private,
            review_state,
            Some(root),
        )
        .await;
        grant(
            &client,
            post,
            CellGrantLevel::Viewer,
            actor_principal(holder),
        )
        .await;
        let steward = async |auth: Option<&RequestActorContext>| {
            review_of(&client, auth, post, moderator_roles)
                .await
                .expect("a live post")
                .1
        };
        assert!(!steward(None).await, "anon {m}");
        assert_eq!(
            steward(Some(&root_owner_ctx)).await,
            stewardable,
            "root owner {m}"
        );
        // the steward arm is never the level
        assert_eq!(
            access_of(&client, Some(&root_owner_ctx), post).await,
            CellAccess::None,
            "{m}: no view"
        );
        assert_eq!(
            steward(Some(&ctx(admin, &[(ROLE_ADMIN, None)]))).await,
            stewardable,
            "admin {m}"
        );
        assert_eq!(
            steward(Some(&ctx(moderator, &[(MODERATOR, Some(root))]))).await,
            stewardable,
            "moderator {m}"
        );
        assert!(
            !steward(Some(&ctx(moderator, &[(MODERATOR, Some(other_root))]))).await,
            "another root's moderator {m}"
        );
        // the author reads through the owner arm, never the steward arm
        assert!(!steward(Some(&author_ctx)).await, "author {m}");
        assert_eq!(
            access_of(&client, Some(&author_ctx), post).await,
            CellAccess::Manage,
            "author {m}"
        );
        assert!(!steward(Some(&ctx(stranger, &[]))).await, "stranger {m}");
        assert!(!steward(Some(&holder_ctx)).await, "grant holder {m}");
        assert_eq!(
            access_of(&client, Some(&holder_ctx), post).await,
            if audience {
                CellAccess::View
            } else {
                CellAccess::None
            },
            "grant holder views {m}"
        );
    }
    // a root itself is no contribution
    assert!(
        !review_of(&client, Some(&root_owner_ctx), root, moderator_roles)
            .await
            .expect("a live root")
            .1,
        "a root"
    );
    // a deleted root stewards nothing, to its owner or its moderator
    let pending = create(
        &client,
        Some(author),
        CellVisibility::Private,
        Some("pending"),
        Some(root),
    )
    .await;
    let moderating = ctx(moderator, &[(MODERATOR, Some(root))]);
    for (label, auth) in [("owner", &root_owner_ctx), ("moderator", &moderating)] {
        assert!(
            review_of(&client, Some(auth), pending, moderator_roles)
                .await
                .expect("a live post")
                .1,
            "{label}: control"
        );
    }
    assert!(
        query_cell_delete(&client, root, Some(root_owner))
            .await
            .expect("delete")
    );
    for (label, auth) in [("owner", &root_owner_ctx), ("moderator", &moderating)] {
        assert!(
            !review_of(&client, Some(auth), pending, moderator_roles)
                .await
                .expect("a live post")
                .1,
            "{label}: deleted root"
        );
    }
}

#[tokio::test]
async fn an_unauthenticated_caller_reads_as_anonymous() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let public_id = create(&client, None, CellVisibility::Public, None, None).await;
    let private_id = create(&client, None, CellVisibility::Private, None, None).await;
    assert_eq!(access_of(&client, None, public_id).await, CellAccess::View);
    assert_eq!(access_of(&client, None, private_id).await, CellAccess::None);
}
