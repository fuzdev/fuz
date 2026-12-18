//! `cell_delete` of a cell that is a scope tears the scope down.
//!
//! A cell whose kind a registered scope kind's resolver names
//! ([`fuz_cell::CellScopeExists`], read through
//! [`fuz_auth::RoleRegistry::cell_kind_is_scope`]) is a scope, and its delete
//! is the scope's teardown, in the delete's transaction: every active grant at
//! the cell revoked and every pending offer there superseded, reason
//! `scope_destroyed` ([`fuz_auth::query_role_grant_revoke_for_scope`]), with a
//! `role_grant_revoke` row per grant and a `role_grant_offer_supersede` row per
//! offer ahead of the `cell_delete` row
//! ([`fuz_auth::emit_scope_teardown_audits`]). Any other cell's delete — a kind
//! no scope kind names, a cell with no kind, a kind whose resolver is not over
//! cells — revokes nothing, and a delete is not recursive, so a scope cell
//! beneath the deleted one keeps its grants. Deleting needs manage, so an
//! `editor` grant on a scope cell tears nothing down.
//!
//! Twin of `fuz_app`'s `src/test/auth/cell_actions.scope_teardown.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_actions::perform_action::PerformActionOptions;
use fuz_auth::actor_queries::query_create_role_grant;
use fuz_auth::{
    AUTH_MIGRATIONS, CreateRoleGrantOfferInput, CredentialType, GrantPath, RoleRegistry, RoleSpec,
    ScopeExists, ScopeKindRegistry, ScopeKindSpec, default_expiry_from_now,
    query_role_grant_offer_create,
};
use fuz_cell::cell_queries::query_cell_create;
use fuz_cell::{CELL_MIGRATIONS, CellScopeExists, CellVisibility};
use fuz_cell_actions::{CellSpecSetOptions, ERROR_CELL_NOT_FOUND, build_cell_spec_set};
use fuz_db::{ActionDb, Pool};
use fuz_http::JsonrpcError;
use fuz_testing::{
    TestEngine, TestingDbOptions, assert_rpc_ok, dispatch_options, perform_as, rpc_refusal,
    seed_account_actor,
};
use serde_json::{Value, json};
use uuid::Uuid;

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "cell_scope_teardown",
    migrations: &[AUTH_MIGRATIONS, CELL_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

/// The scope kind, and the `cell.kind` of its scopes.
const SCOPE_KIND: &str = "space";

/// A cell kind no scope kind names.
const OTHER_KIND: &str = "note";

/// The role granted and offered at the scopes.
const ROLE: &str = "member";

/// A resolver of the scope kind that is not over cells: it names no cell kind,
/// so a cell's delete tears nothing down even where its id is a scope.
struct NotOverCells;

impl ScopeExists for NotOverCells {
    fn exists<'a>(
        &'a self,
        _scope_id: Uuid,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        Box::pin(async { Ok(true) })
    }
}

/// The cell verbs over a registry whose `space` kind resolves by `exists`.
fn options(pool: &Pool, exists: impl ScopeExists + 'static) -> PerformActionOptions {
    let roles = Arc::new(
        RoleRegistry::with_scope_kinds(
            vec![RoleSpec::new(ROLE, vec![GrantPath::Admin]).applicable_scope_kinds([SCOPE_KIND])],
            ScopeKindRegistry::new(vec![ScopeKindSpec::new(SCOPE_KIND, exists)])
                .expect("the scope kinds"),
        )
        .expect("the roles"),
    );
    dispatch_options(
        pool,
        build_cell_spec_set(CellSpecSetOptions::new(roles, None)),
    )
}

/// A private cell of `kind`, owned by `owner_actor`.
async fn seed_cell(
    pool: &Pool,
    kind: Option<&str>,
    parent_id: Option<Uuid>,
    owner_actor: Uuid,
) -> Uuid {
    query_cell_create(
        &pool.get().await.unwrap(),
        &json!({}),
        kind,
        Some(CellVisibility::Private),
        None,
        parent_id,
        parent_id,
        None,
        None,
        Some(owner_actor),
    )
    .await
    .expect("the cell")
    .id
}

/// A grant of `ROLE` to `actor` at `scope_id` (`None` for global).
async fn seed_grant(pool: &Pool, actor: Uuid, scope_id: Option<Uuid>) -> Uuid {
    let kind = scope_id.map(|_| SCOPE_KIND);
    query_create_role_grant(
        &pool.get().await.unwrap(),
        &actor,
        ROLE,
        kind,
        scope_id.as_ref(),
        None,
        None,
    )
    .await
    .expect("the grant")
    .id
}

/// A pending offer of `ROLE` at `scope_id`.
async fn seed_offer(pool: &Pool, from_actor: Uuid, to_account: Uuid, scope_id: Uuid) -> Uuid {
    query_role_grant_offer_create(
        &pool.get().await.unwrap(),
        CreateRoleGrantOfferInput {
            from_actor_id: from_actor,
            to_account_id: to_account,
            to_actor_id: None,
            role: ROLE.to_owned(),
            scope_kind: Some(SCOPE_KIND.to_owned()),
            scope_id: Some(scope_id),
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("the offer")
    .id
}

/// `(revoked_by, revoked_reason)` of a grant, `None` while it is active.
async fn grant_revocation(pool: &Pool, grant_id: Uuid) -> Option<(Option<Uuid>, Option<String>)> {
    let row = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT revoked_at IS NOT NULL, revoked_by, revoked_reason FROM role_grant WHERE id = $1",
            &[&grant_id],
        )
        .await
        .unwrap();
    row.get::<_, bool>(0).then(|| (row.get(1), row.get(2)))
}

/// Whether an offer is superseded.
async fn offer_superseded(pool: &Pool, offer_id: Uuid) -> bool {
    pool.get()
        .await
        .unwrap()
        .query_one(
            "SELECT superseded_at IS NOT NULL FROM role_grant_offer WHERE id = $1",
            &[&offer_id],
        )
        .await
        .unwrap()
        .get(0)
}

/// The newest audit seq — the rows a case writes come after it.
async fn audit_seq(pool: &Pool) -> i64 {
    pool.get()
        .await
        .unwrap()
        .query_one("SELECT COALESCE(max(seq), 0) FROM audit_log", &[])
        .await
        .unwrap()
        .get(0)
}

/// Every audit row after `seq`, in order, as
/// `{event_type, actor_id, account_id, target_account_id, target_actor_id, metadata}`.
async fn audit_rows_after(pool: &Pool, seq: i64) -> Vec<Value> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT event_type, actor_id, account_id, target_account_id, target_actor_id, \
                    metadata::text \
             FROM audit_log WHERE seq > $1 ORDER BY seq",
            &[&seq],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| {
            let metadata: Option<String> = row.get(5);
            json!({
                "event_type": row.get::<_, String>(0),
                "actor_id": row.get::<_, Option<Uuid>>(1),
                "account_id": row.get::<_, Option<Uuid>>(2),
                "target_account_id": row.get::<_, Option<Uuid>>(3),
                "target_actor_id": row.get::<_, Option<Uuid>>(4),
                "metadata": metadata.map(|m| serde_json::from_str::<Value>(&m).unwrap()),
            })
        })
        .collect()
}

/// Deleting a scope cell revokes every active grant at it and supersedes every
/// pending offer there, reason `scope_destroyed`, by the deleter, and writes
/// the teardown's rows ahead of the `cell_delete` row. A global grant, a grant
/// and an offer at another scope, and a grant at a scope cell beneath the
/// deleted one stay.
#[tokio::test]
async fn deleting_a_scope_cell_tears_its_scope_down() {
    let pool = DB.open().await;
    let options = options(&pool, CellScopeExists::new(SCOPE_KIND));
    let (owner, owner_actor) = seed_account_actor(&pool, "teardown_owner").await;
    let (account_a, actor_a) = seed_account_actor(&pool, "teardown_member_a").await;
    let (account_b, actor_b) = seed_account_actor(&pool, "teardown_member_b").await;
    let (recipient, _) = seed_account_actor(&pool, "teardown_recipient").await;
    let space = seed_cell(&pool, Some(SCOPE_KIND), None, owner_actor).await;
    let other_space = seed_cell(&pool, Some(SCOPE_KIND), None, owner_actor).await;
    let child_space = seed_cell(&pool, Some(SCOPE_KIND), Some(space), owner_actor).await;

    let grant_a = seed_grant(&pool, actor_a, Some(space)).await;
    let grant_b = seed_grant(&pool, actor_b, Some(space)).await;
    let global = seed_grant(&pool, actor_a, None).await;
    let at_other = seed_grant(&pool, actor_b, Some(other_space)).await;
    let at_child = seed_grant(&pool, actor_b, Some(child_space)).await;
    let offer = seed_offer(&pool, owner_actor, recipient, space).await;
    let offer_at_other = seed_offer(&pool, owner_actor, recipient, other_space).await;
    let seq = audit_seq(&pool).await;

    assert_rpc_ok(
        perform_as(
            &options,
            "cell_delete",
            json!({ "cell_id": space }),
            owner,
            CredentialType::Session,
        )
        .await,
    );

    let torn_down = Some((Some(owner_actor), Some("scope_destroyed".to_owned())));
    assert_eq!(grant_revocation(&pool, grant_a).await, torn_down);
    assert_eq!(grant_revocation(&pool, grant_b).await, torn_down);
    assert!(
        offer_superseded(&pool, offer).await,
        "the offer at the scope ends"
    );
    assert_eq!(
        grant_revocation(&pool, global).await,
        None,
        "a global grant stays"
    );
    assert_eq!(
        grant_revocation(&pool, at_other).await,
        None,
        "another scope's grant stays"
    );
    assert!(
        !offer_superseded(&pool, offer_at_other).await,
        "another scope's offer stays"
    );
    assert_eq!(
        grant_revocation(&pool, at_child).await,
        None,
        "the delete is not recursive: a scope cell beneath keeps its grants"
    );

    // The teardown's rows, grants in id order, then the delete's.
    let mut revoked = [(grant_a, account_a, actor_a), (grant_b, account_b, actor_b)];
    revoked.sort_by_key(|(id, _, _)| *id);
    let mut expected: Vec<Value> = revoked
        .iter()
        .map(|(id, account, actor)| {
            json!({
                "event_type": "role_grant_revoke",
                "actor_id": owner_actor,
                "account_id": owner,
                "target_account_id": account,
                "target_actor_id": actor,
                "metadata": {
                    "role": ROLE,
                    "role_grant_id": id,
                    "scope_kind": SCOPE_KIND,
                    "scope_id": space,
                    "reason": "scope_destroyed",
                },
            })
        })
        .collect();
    expected.push(json!({
        "event_type": "role_grant_offer_supersede",
        "actor_id": owner_actor,
        "account_id": owner,
        "target_account_id": recipient,
        "target_actor_id": null,
        "metadata": {
            "offer_id": offer,
            "role": ROLE,
            "scope_id": space,
            "reason": "scope_destroyed",
            "cause_id": space,
        },
    }));
    expected.push(json!({
        "event_type": "cell_delete",
        "actor_id": owner_actor,
        "account_id": owner,
        "target_account_id": null,
        "target_actor_id": null,
        "metadata": { "cell_id": space, "kind": SCOPE_KIND },
    }));
    assert_eq!(audit_rows_after(&pool, seq).await, expected);
}

/// A cell whose kind no scope kind's resolver names is no scope: its delete
/// revokes nothing, even with a grant at its id — a kind no scope kind names,
/// a cell with no kind, and a scope kind whose resolver is not over cells.
#[tokio::test]
async fn deleting_a_cell_that_is_no_cell_backed_scope_revokes_nothing() {
    let pool = DB.open().await;
    let (owner, owner_actor) = seed_account_actor(&pool, "no_teardown_owner").await;
    let (_, member) = seed_account_actor(&pool, "no_teardown_member").await;
    let (recipient, _) = seed_account_actor(&pool, "no_teardown_recipient").await;
    let cell_backed = options(&pool, CellScopeExists::new(SCOPE_KIND));
    let not_over_cells = options(&pool, NotOverCells);

    let other_kind = seed_cell(&pool, Some(OTHER_KIND), None, owner_actor).await;
    let kindless = seed_cell(&pool, None, None, owner_actor).await;
    let space = seed_cell(&pool, Some(SCOPE_KIND), None, owner_actor).await;
    let cases = [
        (other_kind, &cell_backed),
        (kindless, &cell_backed),
        (space, &not_over_cells),
    ];
    for (cell_id, options) in cases {
        let grant = seed_grant(&pool, member, Some(cell_id)).await;
        let offer = seed_offer(&pool, owner_actor, recipient, cell_id).await;
        let seq = audit_seq(&pool).await;
        assert_rpc_ok(
            perform_as(
                options,
                "cell_delete",
                json!({ "cell_id": cell_id }),
                owner,
                CredentialType::Session,
            )
            .await,
        );
        assert_eq!(
            grant_revocation(&pool, grant).await,
            None,
            "the grant stays"
        );
        assert!(!offer_superseded(&pool, offer).await, "the offer stays");
        let events: Vec<Value> = audit_rows_after(&pool, seq)
            .await
            .into_iter()
            .map(|row| row["event_type"].clone())
            .collect();
        assert_eq!(events, vec![json!("cell_delete")]);
    }
}

/// A caller refused the delete tears nothing down.
#[tokio::test]
async fn a_refused_delete_tears_nothing_down() {
    let pool = DB.open().await;
    let options = options(&pool, CellScopeExists::new(SCOPE_KIND));
    let (_, owner_actor) = seed_account_actor(&pool, "refused_owner").await;
    let (stranger, _) = seed_account_actor(&pool, "refused_stranger").await;
    let (_, member) = seed_account_actor(&pool, "refused_member").await;
    let (recipient, _) = seed_account_actor(&pool, "refused_recipient").await;
    let space = seed_cell(&pool, Some(SCOPE_KIND), None, owner_actor).await;
    let grant = seed_grant(&pool, member, Some(space)).await;
    let offer = seed_offer(&pool, owner_actor, recipient, space).await;
    let seq = audit_seq(&pool).await;

    let refused = perform_as(
        &options,
        "cell_delete",
        json!({ "cell_id": space }),
        stranger,
        CredentialType::Session,
    )
    .await;
    let (status, reason) = rpc_refusal(&refused);
    assert_eq!((status.as_u16(), reason), (404, Some(ERROR_CELL_NOT_FOUND)));
    assert_eq!(
        grant_revocation(&pool, grant).await,
        None,
        "the grant stays"
    );
    assert!(!offer_superseded(&pool, offer).await, "the offer stays");
    assert_eq!(audit_rows_after(&pool, seq).await, Vec::<Value>::new());
}

/// Deleting needs manage, so an `editor` grant on an owned scope cell is
/// refused the delete with the stranger's mask: the scope's role grants and
/// pending offers survive, and the owner can still tear it down.
#[tokio::test]
async fn an_editor_grant_cannot_delete_a_scope_cell() {
    let pool = DB.open().await;
    let options = options(&pool, CellScopeExists::new(SCOPE_KIND));
    let (owner, owner_actor) = seed_account_actor(&pool, "editor_teardown_owner").await;
    let (editor, editor_actor) = seed_account_actor(&pool, "editor_teardown_editor").await;
    let (_, member) = seed_account_actor(&pool, "editor_teardown_member").await;
    let (recipient, _) = seed_account_actor(&pool, "editor_teardown_recipient").await;
    let space = seed_cell(&pool, Some(SCOPE_KIND), None, owner_actor).await;
    assert_rpc_ok(
        perform_as(
            &options,
            "cell_grant_create",
            json!({
                "cell_id": space,
                "level": "editor",
                "principal": { "kind": "actor", "actor_id": editor_actor },
            }),
            owner,
            CredentialType::Session,
        )
        .await,
    );
    let grant = seed_grant(&pool, member, Some(space)).await;
    let offer = seed_offer(&pool, owner_actor, recipient, space).await;
    let seq = audit_seq(&pool).await;

    let refused = perform_as(
        &options,
        "cell_delete",
        json!({ "cell_id": space }),
        editor,
        CredentialType::Session,
    )
    .await;
    let (status, reason) = rpc_refusal(&refused);
    assert_eq!((status.as_u16(), reason), (404, Some(ERROR_CELL_NOT_FOUND)));
    assert_eq!(
        grant_revocation(&pool, grant).await,
        None,
        "the grant stays"
    );
    assert!(!offer_superseded(&pool, offer).await, "the offer stays");
    assert_eq!(audit_rows_after(&pool, seq).await, Vec::<Value>::new());

    // the control: the editor reaches the cell, and edits it
    assert_rpc_ok(
        perform_as(
            &options,
            "cell_update",
            json!({ "cell_id": space, "data": { "edited": true } }),
            editor,
            CredentialType::Session,
        )
        .await,
    );

    assert_rpc_ok(
        perform_as(
            &options,
            "cell_delete",
            json!({ "cell_id": space }),
            owner,
            CredentialType::Session,
        )
        .await,
    );
    assert!(
        grant_revocation(&pool, grant).await.is_some(),
        "the owner tears it down"
    );
}

/// Deleting a scope cell already deleted is a 404 that revokes nothing — a
/// grant that reached the dead scope by other means stays.
#[tokio::test]
async fn deleting_an_already_deleted_scope_cell_revokes_nothing() {
    let pool = DB.open().await;
    let options = options(&pool, CellScopeExists::new(SCOPE_KIND));
    let (owner, owner_actor) = seed_account_actor(&pool, "redelete_owner").await;
    let (_, member) = seed_account_actor(&pool, "redelete_member").await;
    let space = seed_cell(&pool, Some(SCOPE_KIND), None, owner_actor).await;
    let delete = || {
        perform_as(
            &options,
            "cell_delete",
            json!({ "cell_id": space }),
            owner,
            CredentialType::Session,
        )
    };
    assert_rpc_ok(delete().await);
    let late = seed_grant(&pool, member, Some(space)).await;

    let refused = delete().await;
    let (status, reason) = rpc_refusal(&refused);
    assert_eq!((status.as_u16(), reason), (404, Some(ERROR_CELL_NOT_FOUND)));
    assert_eq!(grant_revocation(&pool, late).await, None, "the grant stays");
}
