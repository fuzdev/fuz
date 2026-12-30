//! Dispatcher-driven authz tests for the cell verbs — the admin bypass and the
//! creation gate on `cell_clone`, run through [`fuz_actions::perform_action`]
//! so the transaction wrap (a refused deep clone leaves nothing behind) is in
//! the path.
//!
//! - **The admin bypass is the global grant.** A scoped `admin` row (legacy
//!   data — builtin roles are global-only, so no grant path mints one) gets
//!   none of admin's reach: `cell_get` 404-masks a private cell, `cell_find`
//!   leaves it out, and a `path` write is `cell_path_admin_only`.
//! - **`cell_find` refuses an out-of-range page.** A `limit` below 1 or past
//!   `CELL_FIND_LIMIT_MAX`, or an `offset` (no field), is `invalid_params`
//!   with no reason, as on the TS twin — never clamped.
//! - **`cell_find` pages by cursor.** In each order, a page boundary between
//!   equal timestamps neither repeats nor skips a row, a row added between two
//!   fetches shifts no page, and a cursor of another order or another verb is
//!   `cursor_invalid`. An `ids` batch is never paged: it answers every live,
//!   viewable id at its cap, and refuses a page field beside it.
//! - **An account-grain caller has no actor for the filters.** A multi-actor
//!   account naming no actor is refused `created_by` and `shared_with`.
//! - **A cell answers by level.** `updated_by` is `null` below edit and
//!   `grant_count` below manage, on `cell_get`, `cell_find` and
//!   `cell_update`.
//! - **`cell_audit_find` pages by keyset.** `limit` defaults to
//!   `CELL_AUDIT_FIND_LIMIT_DEFAULT` and admits `1..=CELL_AUDIT_FIND_LIMIT_MAX`;
//!   the last event's `seq` as the next `seq_before` reaches the rows a full
//!   first page holds back. Out-of-range input is `invalid_params` with no
//!   reason ahead of the admin gate's 404.
//! - **`cell_audit_find` is a global admin's alone.** The owner, an editor, a
//!   viewer, a stranger, a scoped `admin` and a `keeper` get the body a
//!   missing id gets, as does the global admin naming a deleted cell.
//! - **Write data is `CellData`.** A non-object `data` / `with_data_patch`, or
//!   a non-string `label` / `summary`, is `invalid_params` with no reason on
//!   `cell_create`, `cell_update` and `cell_clone`, ahead of the 404 mask on a
//!   missing or hidden cell, as on the TS twin.
//! - **A content write holds its cell to an `expected_revision`.** At any other
//!   it is `409 cell_revision_conflict` with the cell's revision, on every
//!   content write, one that would move nothing included; after the 404 mask
//!   and before the write's other checks, on the row a wait ended with. The
//!   field and item writes answer the revision they leave the cell at.
//! - **`cell_clone` runs the create authorizer.** Every cell a clone writes is
//!   a parentless creation of the source's kind, so a caller the authorizer
//!   denies that root can't mint one by cloning a viewable cell.
//! - **The hooks see the kinds.** The data validator gets the cell's `kind`
//!   with the `data`: the input's on `cell_create`, the existing cell's on a
//!   `cell_update` carrying `data` (none carrying no `data` reaches it), the
//!   source's for every row a `cell_clone` writes. The create authorizer gets
//!   the parent's `kind` as `parent_kind` — `None` for a root, a typeless
//!   parent, and every clone row.
//! - **A tombstoned root refuses contributions.** Soft delete doesn't cascade,
//!   so a live parent can sit under a deleted root; a create under it answers
//!   `cell_not_found` with or without an authorizer mounted, and a mounted one
//!   is never consulted.
//! - **A new fact ref needs possession.** A non-admin `cell_create`,
//!   `cell_update`, or `cell_clone` whose `data` introduces a ref its acting
//!   actor holds no `fact_holder` row for is `403 cell_ref_not_held`, the same
//!   answer for a stored and an unstored hash; putting identical bytes makes
//!   an actor a holder; refs a cell already carries (an update) or its source
//!   carries (each row of a clone, shallow or deep) stay admitted; a global
//!   admin is not gated; a hash inside prose is not a ref; and a database
//!   without the fact chain refuses a new ref the same way.
//! - **The grant authorizer sees only managers.** A mounted
//!   `CellGrantCreateAuthorize` runs after the manage and role gates — a non-manager's 404 and an unknown role's 400 never reach it — for
//!   a new grant and a level change alike; its refusal is
//!   `403 cell_grant_not_authorized` with no grant row and no audit row.
//! - **A grant names a live actor.** An actor-shaped `cell_grant_create` to a
//!   missing actor, a tombstoned one, or one of a soft-deleted account is one
//!   body — `404` `actor not found`, no `data` — after the manage mask (a
//!   non-manager's answer is the same for a live and a missing actor) and
//!   before the grant hook and the owner check (a dead owner's actor is the
//!   actor's 404), with no grant and no audit row; a grant across an
//!   uncommitted delete of its grantee's account waits, then is refused. A
//!   grant between two admins and the last-admin guard never deadlock.
//! - **A move reaches only listed slots.** `cell_item_move` of a slot whose
//!   child the caller can't view, or whose child is soft-deleted, is the
//!   empty slot's body — onto a free key and an occupied one alike — with no
//!   move and no audit row; a viewer of the child and a global admin move it.
//!   Occupancy is not masked: `position_taken` onto a hidden child's key, and
//!   `removed: true` for an item or field remove of a hidden edge.
//! - **The revoke authorizer sees only a scope's would-be steward.** A mounted
//!   `CellGrantRevokeAuthorize` is asked only when the caller neither manages
//!   the cell nor holds the grant, and only for a role-shaped grant with a
//!   scope; its allow revokes with a `steward: true` audit row, its refusal is
//!   the same `404 cell_grant_not_found` as no hook, and a soft-deleted cell
//!   404s before it runs.
//!
//! The suite's databases carry the auth + cell chains — plus the fact chain for
//! the ref-admission cases.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use fuz_actions::perform_action::PerformActionOptions;
use fuz_auth::actor_queries::query_count_active_accounts_with_global_role_locked;
use fuz_auth::{
    AUTH_MIGRATIONS, AccountRow, CredentialType, ROLE_ADMIN, ROLE_KEEPER, RequestActorContext,
    RoleRegistry, RoleSpec,
};
use fuz_cell::cell_field_queries::query_cell_field_set;
use fuz_cell::cell_item_queries::query_cell_item_insert;
use fuz_cell::cell_queries::{
    CELL_FIND_LIMIT_MAX, CellCreateQueryInput, query_cell_create, query_cell_delete,
};
use fuz_cell::{
    CELL_AUDIT_FIND_LIMIT_DEFAULT, CELL_AUDIT_FIND_LIMIT_MAX, CELL_MIGRATIONS, CellVisibility,
};
use fuz_cell_actions::{
    CELL_CLONE_DATA_BYTES_MAX, CELL_RELATIONS_BUNDLE_LIMIT, CellCreateAuthorize,
    CellCreateAuthorizeInput, CellCreateVerdict, CellDataValidator, CellGrantCreateAuthorize,
    CellGrantCreateAuthorizeInput, CellGrantRevokeAuthorize, CellGrantRevokeAuthorizeInput,
    CellSpecSetOptions, build_cell_spec_set,
};
use fuz_db::{ActionDb, Pool};
use fuz_fact::{FACT_MIGRATIONS, FactStore, PgFactStore, PutOptions, query_orphan_facts_delete};
use fuz_http::{JsonrpcError, MAX_JSON_TOKENS};
use fuz_testing::{
    RpcResult, TestEngine, TestingDbOptions, assert_invalid_input_params, assert_rpc_ok,
    dispatch_options, execute_sql, grant_role, grant_scoped_role, perform_as, query_scalar, race,
    rpc_refusal, seed_account_actor, seed_extra_actor, until_lock_waiters,
};
use serde_json::{Value, json};
use uuid::Uuid;

/// A registered non-builtin role, for role-shaped grants.
const ROLE_MEMBER: &str = "member";

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_cell_actions",
    migrations: &[AUTH_MIGRATIONS, CELL_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

/// [`DB`] plus the fact chain — the ref-admission cases need `fact_holder`.
const DB_WITH_FACTS: TestingDbOptions<'static> = TestingDbOptions {
    migrations: &[AUTH_MIGRATIONS, CELL_MIGRATIONS, FACT_MIGRATIONS],
    ..DB
};

/// A creation policy in the directory model's shape: a `space` root is
/// admin-only (the global grant), every other parentless create is open.
struct SpaceRootsAdminOnly;

impl CellCreateAuthorize for SpaceRootsAdminOnly {
    fn authorize<'a>(
        &'a self,
        auth: &'a RequestActorContext,
        input: &'a CellCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellCreateVerdict, JsonrpcError>> {
        let deny = input.root_id.is_none()
            && input.kind.as_deref() == Some("space")
            && !auth.has_scoped_role(ROLE_ADMIN, None);
        Box::pin(async move {
            Ok(if deny {
                CellCreateVerdict::Deny
            } else {
                CellCreateVerdict::Allow
            })
        })
    }
}

/// An authorizer that admits everything and counts its calls — for asserting
/// a refusal lands before the authorizer is consulted.
#[derive(Default)]
struct CountingAllow {
    calls: AtomicUsize,
}

impl CellCreateAuthorize for CountingAllow {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        _input: &'a CellCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellCreateVerdict, JsonrpcError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(CellCreateVerdict::Allow) })
    }
}

fn options(pool: &Pool) -> PerformActionOptions {
    options_with(pool, Some(Arc::new(SpaceRootsAdminOnly)))
}

fn options_with(
    pool: &Pool,
    authorizer: Option<Arc<dyn CellCreateAuthorize>>,
) -> PerformActionOptions {
    options_full(pool, authorizer, None)
}

fn options_full(
    pool: &Pool,
    create_authorizer: Option<Arc<dyn CellCreateAuthorize>>,
    grant_create_authorizer: Option<Arc<dyn CellGrantCreateAuthorize>>,
) -> PerformActionOptions {
    options_all(pool, create_authorizer, grant_create_authorizer, None)
}

fn options_all(
    pool: &Pool,
    create_authorizer: Option<Arc<dyn CellCreateAuthorize>>,
    grant_create_authorizer: Option<Arc<dyn CellGrantCreateAuthorize>>,
    grant_revoke_authorizer: Option<Arc<dyn CellGrantRevokeAuthorize>>,
) -> PerformActionOptions {
    options_from(
        pool,
        CellSpecSetOptions {
            roles: test_roles(),
            validator: None,
            create_authorizer,
            grant_create_authorizer,
            grant_revoke_authorizer,
        },
    )
}

fn test_roles() -> Arc<RoleRegistry> {
    Arc::new(RoleRegistry::new(vec![RoleSpec::new(ROLE_MEMBER, vec![])]).expect("valid registry"))
}

fn options_from(pool: &Pool, cell_options: CellSpecSetOptions) -> PerformActionOptions {
    dispatch_options(pool, build_cell_spec_set(cell_options))
}

/// Seed a single-actor account; returns the account row and its actor id.
async fn seed(pool: &Pool, username: &str) -> (AccountRow, Uuid) {
    let (account_id, actor_id) = seed_account_actor(pool, username).await;
    (
        AccountRow {
            id: account_id,
            username: username.to_owned(),
        },
        actor_id,
    )
}

/// Seed a cell owned by `created_by`.
async fn seed_cell(pool: &Pool, kind: &str, visibility: CellVisibility, created_by: Uuid) -> Uuid {
    let client = pool.get().await.unwrap();
    query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some(kind),
            visibility: Some(visibility),
            created_by: Some(created_by),
            ..CellCreateQueryInput::new(&json!({"label": kind}))
        },
    )
    .await
    .expect("seed cell")
    .id
}

async fn run(
    options: &PerformActionOptions,
    method: &str,
    params: Value,
    account: &AccountRow,
) -> RpcResult {
    perform_as(options, method, params, account.id, CredentialType::Session).await
}

/// The `(status, data.reason)` of a refused call.
#[track_caller]
fn refusal(result: &RpcResult) -> (u16, String) {
    let (status, reason) = rpc_refusal(result);
    (status.as_u16(), reason.unwrap_or("").to_owned())
}

/// A schema-level refusal: 400 `invalid_params` with the generic message and
/// no `data`, whichever field was malformed.
#[track_caller]
fn assert_invalid_params(result: &RpcResult, label: &str) {
    match result {
        Err(error) => {
            let status = fuz_http::jsonrpc_error_code_to_http_status(error.code);
            assert_eq!(status.as_u16(), 400, "{label}: {error:?}");
            assert_invalid_input_params(error, None);
        }
        Ok(_) => panic!("{label}: malformed params were admitted"),
    }
}

async fn count_cells(pool: &Pool) -> i64 {
    query_scalar(pool, "SELECT count(*) FROM cell", &[]).await
}

/// `cell_find` refuses an out-of-range page — `limit` below 1 or past
/// `CELL_FIND_LIMIT_MAX` — rather than clamping it, as the TS twin's schema
/// does: 400 `invalid_params` with the generic message and no `data` — and so
/// are the enum-valued filters' other values (`shared_with`, `order_by`,
/// `order_direction`) and `offset`, which is no field. A page inside the
/// bounds is served.
#[tokio::test]
async fn cell_find_refuses_an_out_of_range_page() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    for _ in 0..3 {
        seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    }

    for params in [
        json!({"limit": 0}),
        json!({"limit": CELL_FIND_LIMIT_MAX + 1}),
        json!({"limit": -1}),
        json!({"offset": 0}),
        json!({"shared_with": "bogus"}),
        json!({"order_by": "bogus"}),
        json!({"order_direction": "bogus"}),
    ] {
        let result = run(&options, "cell_find", params.clone(), &owner).await;
        assert_invalid_params(&result, &params.to_string());
    }

    let at_max = assert_rpc_ok(
        run(
            &options,
            "cell_find",
            json!({"limit": CELL_FIND_LIMIT_MAX}),
            &owner,
        )
        .await,
    );
    assert_eq!(at_max["rows"].as_array().unwrap().len(), 3);
    assert_eq!(at_max["next_cursor"], Value::Null);
}

/// The ids of a `cell_find` answer's `rows`.
fn row_ids(output: &Value) -> Vec<Uuid> {
    output["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|c| c["id"].as_str().unwrap().parse().unwrap())
        .collect()
}

/// Every page of `cell_find` under `params`, following `next_cursor`.
async fn all_pages(
    options: &PerformActionOptions,
    params: &Value,
    account: &AccountRow,
) -> Vec<Vec<Uuid>> {
    let mut pages = Vec::new();
    let mut cursor = Value::Null;
    loop {
        let mut page_params = params.clone();
        page_params["cursor"] = cursor;
        let page = assert_rpc_ok(run(options, "cell_find", page_params, account).await);
        pages.push(row_ids(&page));
        cursor = page["next_cursor"].clone();
        if cursor.is_null() {
            return pages;
        }
        assert!(pages.len() <= 50, "paging never ends");
    }
}

/// `cell_find` pages by keyset cursor in each order, the twin's
/// `cell_actions.find.db.test.ts` cases: a page boundary between equal
/// timestamps neither repeats nor skips a row, a row added between two fetches
/// shifts no page, `updated_at` reads the creation until a first edit, and a
/// cursor of another order or another verb is `cursor_invalid`.
#[tokio::test]
async fn cell_find_pages_by_cursor() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(seed_cell(&pool, "tie", CellVisibility::Private, owner_actor).await);
    }
    // every row at one instant, so the id alone orders them, and an edit at
    // that same instant on two of them, so `updated_at` ties too
    execute_sql(
        &pool,
        "UPDATE cell SET created_at = '2026-01-01T00:00:00.123456Z' WHERE id = ANY($1::uuid[])",
        &[&ids],
    )
    .await;
    execute_sql(
        &pool,
        "UPDATE cell SET updated_at = '2026-01-01T00:00:00.123456Z' WHERE id = ANY($1::uuid[])",
        &[&ids[..2].to_vec()],
    )
    .await;
    let mut by_id_desc = ids.clone();
    by_id_desc.sort_unstable();
    by_id_desc.reverse();
    let mut by_id_asc = by_id_desc.clone();
    by_id_asc.reverse();
    for (order, expected) in [
        (json!({}), &by_id_desc),
        (json!({"order_direction": "asc"}), &by_id_asc),
        (json!({"order_by": "updated_at"}), &by_id_desc),
        (
            json!({"order_by": "updated_at", "order_direction": "asc"}),
            &by_id_asc,
        ),
    ] {
        for limit in [1, 2, 3] {
            let mut params = order.clone();
            params["kind"] = json!("tie");
            params["limit"] = json!(limit);
            let flat: Vec<Uuid> = all_pages(&options, &params, &owner)
                .await
                .into_iter()
                .flatten()
                .collect();
            assert_eq!(&flat, expected, "{order} limit {limit}");
        }
    }

    // a row added between two fetches shifts no page
    let mut notes = Vec::new();
    for _ in 0..4 {
        notes.push(seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await);
    }
    let first = assert_rpc_ok(
        run(
            &options,
            "cell_find",
            json!({"kind": "note", "limit": 2}),
            &owner,
        )
        .await,
    );
    assert_eq!(row_ids(&first), vec![notes[3], notes[2]]);
    let cursor = first["next_cursor"].as_str().unwrap().to_owned();
    assert!(cursor.starts_with("v1.cell_cd."), "{cursor}");
    let added = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let second = assert_rpc_ok(
        run(
            &options,
            "cell_find",
            json!({"kind": "note", "limit": 2, "cursor": cursor}),
            &owner,
        )
        .await,
    );
    assert_eq!(row_ids(&second), vec![notes[1], notes[0]]);
    // an edit moves a cell to the front of `updated_at`
    assert_rpc_ok(
        run(
            &options,
            "cell_update",
            json!({"cell_id": notes[0], "data": {"label": "edited"}}),
            &owner,
        )
        .await,
    );
    let by_edit = assert_rpc_ok(
        run(
            &options,
            "cell_find",
            json!({"kind": "note", "order_by": "updated_at"}),
            &owner,
        )
        .await,
    );
    assert_eq!(
        row_ids(&by_edit),
        vec![notes[0], added, notes[3], notes[2], notes[1]]
    );

    // a cursor is refused under another order, as is another verb's
    for order in [
        json!({"order_direction": "asc"}),
        json!({"order_by": "updated_at"}),
        json!({"order_by": "updated_at", "order_direction": "asc"}),
    ] {
        let mut params = order.clone();
        params["cursor"] = json!(cursor);
        let refused = run(&options, "cell_find", params, &owner).await;
        assert_eq!(
            refusal(&refused),
            (400, "cursor_invalid".to_owned()),
            "{order}"
        );
    }
    let mut parts = cursor.split('.').skip(2);
    let (micros, id) = (parts.next().unwrap(), parts.next().unwrap());
    for foreign in [
        json!(format!("v1.{micros}.{id}")),
        json!(format!("v1.cd.{micros}.{id}")),
        json!(format!("v1.invite_cd.{micros}.{id}")),
        json!(format!("v1.session_cd.{micros}.{}", "ab".repeat(32))),
        json!(format!("v1.cell_cd.253402300800000000.{id}")),
        json!(7),
    ] {
        let refused = run(&options, "cell_find", json!({"cursor": foreign}), &owner).await;
        assert_eq!(
            refusal(&refused),
            (400, "cursor_invalid".to_owned()),
            "{foreign}"
        );
    }
}

/// An `ids` batch is never paged: at its cap it answers every live, viewable
/// id named with `next_cursor: null`, past the default page; a page field
/// beside it is `cell_find_ids_unpaged`; a filter combines with it.
#[tokio::test]
async fn cell_find_ids_is_one_unpaged_batch() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (_, stranger_actor) = seed(&pool, "stranger").await;
    let default_page = usize::try_from(fuz_cell::cell_queries::CELL_FIND_LIMIT_DEFAULT).unwrap();
    let mut named = Vec::new();
    for _ in 0..default_page + 2 {
        named.push(seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await);
    }
    let hidden = seed_cell(&pool, "note", CellVisibility::Private, stranger_actor).await;
    let deleted = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let client = pool.get().await.unwrap();
    assert!(query_cell_delete(&client, deleted).await.unwrap());
    let mut ids: Vec<Uuid> = named.clone();
    ids.extend([hidden, deleted]);
    while ids.len() < usize::try_from(CELL_FIND_LIMIT_MAX).unwrap() {
        ids.push(Uuid::new_v4());
    }
    let batch = assert_rpc_ok(run(&options, "cell_find", json!({"ids": ids}), &owner).await);
    let mut got = row_ids(&batch);
    got.sort_unstable();
    let mut want = named.clone();
    want.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(batch["next_cursor"], Value::Null);

    let pair = json!([named[0], named[1]]);
    for extra in [
        json!({"limit": 1}),
        json!({"cursor": format!("v1.cell_cd.1.{}", named[0])}),
        json!({"order_by": "created_at"}),
        json!({"order_direction": "desc"}),
    ] {
        let mut params = extra.clone();
        params["ids"] = pair.clone();
        let refused = run(&options, "cell_find", params, &owner).await;
        assert_eq!(
            refusal(&refused),
            (400, "cell_find_ids_unpaged".to_owned()),
            "{extra}"
        );
    }
    let filtered = assert_rpc_ok(
        run(
            &options,
            "cell_find",
            json!({"ids": pair, "kind": "other"}),
            &owner,
        )
        .await,
    );
    assert!(row_ids(&filtered).is_empty());
    assert_rpc_ok(
        run(
            &options,
            "cell_find",
            json!({"ids": pair, "cursor": null}),
            &owner,
        )
        .await,
    );
}

/// An account-grain caller — a multi-actor account naming no actor — is
/// refused `created_by` and `shared_with` on `cell_find`, as an
/// unauthenticated one is, and served both once it names an actor.
#[tokio::test]
async fn cell_find_refuses_filters_to_an_account_grain_caller() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    seed_extra_actor(&pool, owner.id, "second").await;
    for (params, reason) in [
        (
            json!({"created_by": owner_actor}),
            "cell_find_created_by_requires_auth",
        ),
        (
            json!({"shared_with": "me"}),
            "cell_find_shared_with_requires_auth",
        ),
    ] {
        let refused = run(&options, "cell_find", params.clone(), &owner).await;
        assert_eq!(refusal(&refused), (400, reason.to_owned()), "{params}");
        let mut acting = params.clone();
        acting["acting"] = json!(owner_actor);
        assert_rpc_ok(run(&options, "cell_find", acting, &owner).await);
    }
    assert_rpc_ok(run(&options, "cell_find", json!({}), &owner).await);
}

/// Every verb answering a cell answers `updated_by` only to an editor and
/// `grant_count` only to a manager: `cell_get` and `cell_find` by the
/// caller's level, `cell_update` by the editor's own.
#[tokio::test]
async fn a_cell_answers_updated_by_and_grant_count_by_level() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, _) = seed(&pool, "owner").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let (viewer, viewer_actor) = seed(&pool, "viewer").await;
    let created = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"kind": "note", "data": {}}),
            &owner,
        )
        .await,
    );
    assert_eq!(created["cell"]["grant_count"], json!(0));
    let cell_id = created["cell"]["id"].clone();
    for (actor, level) in [(editor_actor, "editor"), (viewer_actor, "viewer")] {
        assert_rpc_ok(
            run(
                &options,
                "cell_grant_create",
                json!({"cell_id": cell_id, "level": level, "principal": {"kind": "actor", "actor_id": actor}}),
                &owner,
            )
            .await,
        );
    }
    let updated = assert_rpc_ok(
        run(
            &options,
            "cell_update",
            json!({"cell_id": cell_id, "data": {"label": "by the editor"}}),
            &editor,
        )
        .await,
    );
    assert_eq!(updated["cell"]["updated_by"], json!(editor_actor));
    assert_eq!(updated["cell"]["grant_count"], Value::Null);
    let as_manager = json!({"updated_by": editor_actor, "grant_count": 2});
    let as_editor = json!({"updated_by": editor_actor, "grant_count": null});
    let as_viewer = json!({"updated_by": null, "grant_count": null});
    for (account, expected) in [
        (&owner, &as_manager),
        (&editor, &as_editor),
        (&viewer, &as_viewer),
    ] {
        let got = assert_rpc_ok(run(&options, "cell_get", json!({"id": cell_id}), account).await);
        let listed =
            assert_rpc_ok(run(&options, "cell_find", json!({"ids": [cell_id]}), account).await);
        for cell in [&got["cell"], &listed["rows"][0]] {
            let seen =
                json!({"updated_by": cell["updated_by"], "grant_count": cell["grant_count"]});
            assert_eq!(&seen, expected, "{}", account.username);
        }
    }
}

/// Insert `count` audit rows naming `cell` under `cell_id`, the key every
/// cell mutation's envelope carries.
async fn insert_cell_audit_rows(pool: &Pool, actor: Uuid, cell: Uuid, count: usize) {
    let metadata = json!({ "cell_id": cell }).to_string();
    for _ in 0..count {
        execute_sql(
            pool,
            "INSERT INTO audit_log (event_type, outcome, actor_id, metadata)
             VALUES ('cell_field_set', 'success', $1, $2::text::jsonb)",
            &[&actor, &metadata],
        )
        .await;
    }
}

/// The `seq`s of a `cell_audit_find` page, in wire order.
#[track_caller]
fn audit_seqs(output: &Value) -> Vec<i64> {
    output["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect()
}

/// `cell_audit_find` pages by keyset: `limit` defaults to
/// `CELL_AUDIT_FIND_LIMIT_DEFAULT` and admits `1..=CELL_AUDIT_FIND_LIMIT_MAX`,
/// and passing the last `seq` as `seq_before` walks the whole timeline, so a
/// flood of newer rows can't bury older ones. Out of bounds — a `limit` of 0
/// or past the max, a `seq_before` below 1, a fraction, an explicit `null`,
/// an unknown key — is 400 `invalid_params` with the generic message and no
/// `data`, as the TS twin's schema answers, ahead of the admin gate's 404.
#[tokio::test]
async fn cell_audit_find_pages_and_refuses_out_of_range_input() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let total = usize::try_from(CELL_AUDIT_FIND_LIMIT_MAX).unwrap() + 5;
    insert_cell_audit_rows(&pool, owner_actor, cell, total).await;

    for params in [
        json!({"cell_id": cell, "limit": 0}),
        json!({"cell_id": cell, "limit": CELL_AUDIT_FIND_LIMIT_MAX + 1}),
        json!({"cell_id": cell, "limit": -1}),
        json!({"cell_id": cell, "limit": 1.5}),
        json!({"cell_id": cell, "limit": null}),
        json!({"cell_id": cell, "seq_before": 0}),
        json!({"cell_id": cell, "seq_before": -1}),
        json!({"cell_id": cell, "seq_before": 1.5}),
        json!({"cell_id": cell, "seq_before": null}),
        json!({"cell_id": cell, "seq_before": fuz_http::SAFE_INTEGER_MAX + 1}),
        json!({"cell_id": cell, "before": 10}),
        json!({"cell_id": cell, "offset": 0}),
    ] {
        for caller in [&admin, &owner, &stranger] {
            let result = run(&options, "cell_audit_find", params.clone(), caller).await;
            assert_invalid_params(&result, &params.to_string());
        }
    }

    // in bounds, the owner and a stranger get the admin gate's 404 mask
    for caller in [&owner, &stranger] {
        assert_eq!(
            refusal(
                &run(
                    &options,
                    "cell_audit_find",
                    json!({"cell_id": cell}),
                    caller
                )
                .await
            ),
            (404, "cell_not_found".to_owned()),
            "{}",
            caller.username
        );
    }

    let default_page = assert_rpc_ok(
        run(
            &options,
            "cell_audit_find",
            json!({"cell_id": cell}),
            &admin,
        )
        .await,
    );
    let default_seqs = audit_seqs(&default_page);
    assert_eq!(
        default_seqs.len(),
        usize::try_from(CELL_AUDIT_FIND_LIMIT_DEFAULT).unwrap()
    );
    assert!(default_seqs.windows(2).all(|w| w[0] > w[1]), "newest first");
    let one = assert_rpc_ok(
        run(
            &options,
            "cell_audit_find",
            json!({"cell_id": cell, "limit": 1}),
            &admin,
        )
        .await,
    );
    assert_eq!(audit_seqs(&one), default_seqs[..1]);
    let at_max = assert_rpc_ok(
        run(
            &options,
            "cell_audit_find",
            json!({"cell_id": cell, "limit": CELL_AUDIT_FIND_LIMIT_MAX}),
            &admin,
        )
        .await,
    );
    let at_max = audit_seqs(&at_max);
    assert_eq!(
        at_max.len(),
        usize::try_from(CELL_AUDIT_FIND_LIMIT_MAX).unwrap()
    );

    // the cursor reaches the rows under the first full page, then runs out
    let rest = assert_rpc_ok(
        run(
            &options,
            "cell_audit_find",
            json!({"cell_id": cell, "seq_before": at_max.last().unwrap(), "limit": 200}),
            &admin,
        )
        .await,
    );
    let rest = audit_seqs(&rest);
    assert_eq!(rest.len(), 5);
    assert!(rest[0] < *at_max.last().unwrap(), "the cursor is exclusive");
    let past_oldest = assert_rpc_ok(
        run(
            &options,
            "cell_audit_find",
            json!({"cell_id": cell, "seq_before": rest.last().unwrap()}),
            &admin,
        )
        .await,
    );
    assert!(audit_seqs(&past_oldest).is_empty());
}

/// `cell_audit_find` is a global admin's alone, no cell level's: the owner,
/// an editor, a viewer, a stranger, the holder of an `admin` grant at a scope
/// and a `keeper`, each able to `cell_get` the public cell, get the whole wire
/// body a missing id gets, as does the global admin naming a deleted cell,
/// while the global admin reads the live cell's timeline.
#[tokio::test]
async fn cell_audit_find_is_a_global_admins_alone() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let (viewer, viewer_actor) = seed(&pool, "viewer").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let (scoped_admin, scoped_actor) = seed(&pool, "scoped_admin").await;
    let (keeper, keeper_actor) = seed(&pool, "keeper").await;
    grant_role(&pool, keeper_actor, ROLE_KEEPER).await;
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let cell = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    grant_scoped_role(&pool, scoped_actor, ROLE_ADMIN, "space", cell).await;
    for (actor, level) in [(editor_actor, "editor"), (viewer_actor, "viewer")] {
        assert_rpc_ok(
            run(
                &options,
                "cell_grant_create",
                json!({"cell_id": cell, "level": level, "principal": {"kind": "actor", "actor_id": actor}}),
                &owner,
            )
            .await,
        );
    }
    insert_cell_audit_rows(&pool, owner_actor, cell, 1).await;

    let timeline = assert_rpc_ok(
        run(
            &options,
            "cell_audit_find",
            json!({"cell_id": cell}),
            &admin,
        )
        .await,
    );
    assert!(!audit_seqs(&timeline).is_empty(), "the admin reads it");

    let missing = run(
        &options,
        "cell_audit_find",
        json!({"cell_id": Uuid::nil()}),
        &admin,
    )
    .await;
    assert_eq!(refusal(&missing), (404, "cell_not_found".to_owned()));
    let miss = refusal_wire(&missing);
    for caller in [&owner, &editor, &viewer, &stranger, &scoped_admin, &keeper] {
        assert_rpc_ok(run(&options, "cell_get", json!({"id": cell}), caller).await);
        let denied = run(
            &options,
            "cell_audit_find",
            json!({"cell_id": cell}),
            caller,
        )
        .await;
        assert_eq!(refusal(&denied).0, 404, "{}", caller.username);
        assert_eq!(refusal_wire(&denied), miss, "{}", caller.username);
    }

    assert_rpc_ok(run(&options, "cell_delete", json!({"cell_id": cell}), &owner).await);
    let deleted = run(
        &options,
        "cell_audit_find",
        json!({"cell_id": cell}),
        &admin,
    )
    .await;
    assert_eq!(refusal_wire(&deleted), miss, "a deleted cell");
}

/// The cell content a write carries must be `CellData` — an object whose
/// `label` and `summary`, when present, are strings — or the verb answers 400
/// `invalid_params` with the generic message and no `data`, as the TS twin's
/// schema does. The refusal comes ahead of every handler check: nothing is
/// written, and `cell_update` / `cell_clone` refuse a mistyped `data` before
/// the existence and visibility check that 404-masks a missing or hidden cell.
#[tokio::test]
async fn cell_data_of_the_wrong_type_is_refused_before_any_cell_check() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let hidden = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let missing = Uuid::new_v4();

    let bad_data = [
        json!("not_an_object"),
        json!(42),
        json!(true),
        json!([1]),
        json!({"label": 123}),
        json!({"label": Value::Null}),
        json!({"summary": {}}),
        json!({"summary": false}),
    ];
    let before = count_cells(&pool).await;
    for data in bad_data {
        assert_invalid_params(
            &run(&options, "cell_create", json!({"data": data}), &owner).await,
            &format!("cell_create data {data}"),
        );
        for (cell_id, as_who) in [(missing, &owner), (hidden, &stranger)] {
            assert_invalid_params(
                &run(
                    &options,
                    "cell_update",
                    json!({"cell_id": cell_id, "data": data}),
                    as_who,
                )
                .await,
                &format!("cell_update {cell_id} data {data}"),
            );
            assert_invalid_params(
                &run(
                    &options,
                    "cell_clone",
                    json!({"original_id": cell_id, "with_data_patch": data}),
                    as_who,
                )
                .await,
                &format!("cell_clone {cell_id} with_data_patch {data}"),
            );
        }
    }
    assert_eq!(
        count_cells(&pool).await,
        before,
        "a refused write wrote a cell"
    );

    // the loose schema's extras pass through, and well-typed data still meets
    // the 404 mask on a missing cell
    let created = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"data": {"label": "l", "summary": "s", "extra": [1, null]}}),
            &owner,
        )
        .await,
    );
    assert_eq!(
        created["cell"]["data"],
        json!({"label": "l", "summary": "s", "extra": [1, null]})
    );
    let result = run(
        &options,
        "cell_update",
        json!({"cell_id": missing, "data": {"label": "l"}}),
        &owner,
    )
    .await;
    assert_eq!(refusal(&result), (404, "cell_not_found".to_owned()));
}

#[tokio::test]
async fn the_cell_admin_bypass_requires_a_global_admin() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (_, owner) = seed(&pool, "owner").await;
    let private = seed_cell(&pool, "note", CellVisibility::Private, owner).await;

    let (scoped_admin, scoped_actor) = seed(&pool, "scoped_admin").await;
    grant_scoped_role(&pool, scoped_actor, ROLE_ADMIN, "space", private).await;
    let (global_admin, global_actor) = seed(&pool, "global_admin").await;
    grant_role(&pool, global_actor, ROLE_ADMIN).await;

    // cell_get: 404-masked for the scoped admin, served to the global one.
    let get = run(&options, "cell_get", json!({"id": private}), &scoped_admin).await;
    assert_eq!(refusal(&get).0, 404);
    let got = assert_rpc_ok(run(&options, "cell_get", json!({"id": private}), &global_admin).await);
    assert_eq!(got["cell"]["id"], json!(private));

    // cell_find: the admin visibility branch is global-only.
    let listed = |value: &Value| {
        value["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == json!(private))
    };
    let scoped_find = assert_rpc_ok(run(&options, "cell_find", json!({}), &scoped_admin).await);
    assert!(!listed(&scoped_find), "a scoped admin doesn't find it");
    let global_find = assert_rpc_ok(run(&options, "cell_find", json!({}), &global_admin).await);
    assert!(listed(&global_find), "the global admin does");

    // `path` writes are admin-only — the global admin.
    let path_write = run(
        &options,
        "cell_create",
        json!({"kind": "note", "data": {}, "path": "/scoped"}),
        &scoped_admin,
    )
    .await;
    assert_eq!(
        refusal(&path_write),
        (403, "cell_path_admin_only".to_owned())
    );
    assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"kind": "note", "data": {}, "path": "/global"}),
            &global_admin,
        )
        .await,
    );
}

/// A `path` another cell holds is a 409 on a create and an update alike, and
/// neither writes.
#[tokio::test]
async fn a_taken_path_is_a_conflict() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let other = seed_cell(&pool, "note", CellVisibility::Private, admin_actor).await;
    let create = json!({"kind": "note", "data": {}, "path": "/taken"});
    assert_rpc_ok(run(&options, "cell_create", create.clone(), &admin).await);
    let before = count_cells(&pool).await;

    let update = json!({"cell_id": other, "path": "/taken"});
    for (method, params) in [("cell_create", create), ("cell_update", update)] {
        let result = run(&options, method, params, &admin).await;
        assert_eq!(
            refusal(&result),
            (409, "cell_path_taken".to_owned()),
            "{method}"
        );
    }
    assert_eq!(count_cells(&pool).await, before, "a refused create wrote");
    let got = assert_rpc_ok(run(&options, "cell_get", json!({"id": other}), &admin).await);
    assert_eq!(got["cell"]["path"], Value::Null, "a refused update wrote");
}

/// A malformed `path` is `invalid_params` to anyone, ahead of the admin-only
/// refusal, on a create as on an update: the TS twin's schema refuses it
/// before its handler runs.
#[tokio::test]
async fn a_malformed_path_is_invalid_params_before_it_is_admin_only() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (member, member_actor) = seed(&pool, "member").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, member_actor).await;
    let before = count_cells(&pool).await;

    for path in [String::new(), "a".repeat(257)] {
        let label = format!("a path of {} characters", path.len());
        assert_invalid_params(
            &run(
                &options,
                "cell_create",
                json!({"data": {}, "path": path}),
                &member,
            )
            .await,
            &format!("cell_create with {label}"),
        );
        assert_invalid_params(
            &run(
                &options,
                "cell_update",
                json!({"cell_id": cell, "path": path}),
                &member,
            )
            .await,
            &format!("cell_update with {label}"),
        );
    }
    // a well-formed one still meets the admin gate, the longest included
    for path in ["/mine".to_owned(), "a".repeat(256)] {
        let result = run(
            &options,
            "cell_create",
            json!({"data": {}, "path": path}),
            &member,
        )
        .await;
        assert_eq!(refusal(&result), (403, "cell_path_admin_only".to_owned()));
    }
    assert_eq!(count_cells(&pool).await, before, "a refused create wrote");
}

#[tokio::test]
async fn cell_clone_runs_the_create_authorizer() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let (member, _) = seed(&pool, "member").await;

    // An admin-created public space, and a public note holding a space child.
    let space = seed_cell(&pool, "space", CellVisibility::Public, admin_actor).await;
    let note = seed_cell(&pool, "note", CellVisibility::Public, admin_actor).await;
    {
        let client = pool.get().await.unwrap();
        query_cell_item_insert(&client, note, "a0", space)
            .await
            .expect("attach child");
    }
    let before = count_cells(&pool).await;

    // The member may not create a `space` root, so it may not clone one.
    let denied = run(
        &options,
        "cell_clone",
        json!({"original_id": space}),
        &member,
    )
    .await;
    assert_eq!(refusal(&denied), (403, "cell_create_forbidden".to_owned()));
    // A deep clone gates every cell it writes: the `space` child is refused and
    // the transaction takes the already-written root with it.
    let deep = run(
        &options,
        "cell_clone",
        json!({"original_id": note, "deep": true}),
        &member,
    )
    .await;
    assert_eq!(refusal(&deep), (403, "cell_create_forbidden".to_owned()));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");

    // What the policy admits still clones: a shallow note clone (the child is
    // an edge, not a new cell), and the admin's space clone.
    let shallow = assert_rpc_ok(
        run(
            &options,
            "cell_clone",
            json!({"original_id": note}),
            &member,
        )
        .await,
    );
    assert_ne!(shallow["cell"]["id"], json!(note));
    assert_rpc_ok(
        run(
            &options,
            "cell_clone",
            json!({"original_id": space}),
            &admin,
        )
        .await,
    );
}

/// Put `child` at `count` positions under `parent`, past the RPC budget.
async fn seed_items(pool: &Pool, parent: Uuid, child: Uuid, prefix: &str, count: i32) {
    execute_sql(
        pool,
        "INSERT INTO cell_item (list_id, position, item_id)
         SELECT $1, $2::text || lpad(n::text, 6, '0') || '1', $3
         FROM generate_series(1, $4::int) AS n",
        &[&parent, &prefix, &child, &count],
    )
    .await;
}

/// Point `count` fields of `source` named `<prefix>000001`… at `target`.
async fn seed_fields(pool: &Pool, source: Uuid, target: Uuid, prefix: &str, count: i32) {
    execute_sql(
        pool,
        "INSERT INTO cell_field (source_id, name, target_id)
         SELECT $1, $2::text || lpad(n::text, 6, '0'), $3
         FROM generate_series(1, $4::int) AS n",
        &[&source, &prefix, &target, &count],
    )
    .await;
}

/// `cell_get`'s bundle counts the edges the caller may view (the twin's
/// `cell_relation_visibility.db.test.ts` cases): hidden edges past the limit,
/// ahead of the visible ones, neither take a slot nor set `*_truncated`;
/// exactly the limit visible is whole, and one more is truncated.
#[tokio::test]
async fn cell_get_bundle_counts_viewable_edges() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (reader, _) = seed(&pool, "reader").await;
    let limit = i32::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap();
    let cap = usize::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap();
    let parent = seed_cell(&pool, "list", CellVisibility::Public, owner_actor).await;
    let hidden = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let shown = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let seed_edges = async |end: Uuid, prefix: &str, count: i32| {
        seed_items(&pool, parent, end, prefix, count).await;
        seed_fields(&pool, parent, end, prefix, count).await;
    };
    let get = async |caller: &AccountRow| {
        assert_rpc_ok(run(&options, "cell_get", json!({"id": parent}), caller).await)
    };
    let ends = |bundle: &Value, key: &str, end: &str| -> Vec<String> {
        bundle[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e[end].as_str().unwrap().to_owned())
            .collect()
    };
    seed_edges(hidden, "a", limit + 3).await;
    seed_edges(shown, "b", 1).await;

    let seen = get(&reader).await;
    assert_eq!(ends(&seen, "items", "item_id"), [shown.to_string()]);
    assert_eq!(ends(&seen, "fields", "target_id"), [shown.to_string()]);
    assert_eq!(
        seen["items_truncated"],
        json!(false),
        "hidden items do not count"
    );
    assert_eq!(
        seen["fields_truncated"],
        json!(false),
        "hidden fields do not count"
    );
    // the owner views every far end: past the limit, so truncated
    let owned = get(&owner).await;
    assert_eq!(owned["items"].as_array().unwrap().len(), cap);
    assert_eq!(owned["fields"].as_array().unwrap().len(), cap);
    assert_eq!(owned["items_truncated"], json!(true));
    assert_eq!(owned["fields_truncated"], json!(true));

    // exactly the limit visible is whole
    seed_edges(shown, "c", limit - 1).await;
    let whole = get(&reader).await;
    assert_eq!(whole["items"].as_array().unwrap().len(), cap);
    assert_eq!(whole["fields"].as_array().unwrap().len(), cap);
    assert_eq!(whole["items_truncated"], json!(false));
    assert_eq!(whole["fields_truncated"], json!(false));
    // one more is truncated, the first `limit` kept in order
    seed_edges(shown, "d", 1).await;
    let past = get(&reader).await;
    assert_eq!(past["items"].as_array().unwrap().len(), cap);
    assert_eq!(past["fields"].as_array().unwrap().len(), cap);
    assert_eq!(past["items_truncated"], json!(true));
    assert_eq!(past["fields_truncated"], json!(true));
    let last = past["items"].as_array().unwrap().last().unwrap()["position"].clone();
    assert_eq!(last, json!(format!("c{:06}1", limit - 1)));
}

#[tokio::test]
async fn cell_clone_refuses_past_its_bounds() {
    const TOO_LARGE: (u16, &str) = (400, "cell_clone_too_large");
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (cloner, _) = seed(&pool, "cloner").await;
    let limit = i32::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap();
    let clone = async |source: Uuid, deep: bool, caller: &AccountRow| {
        run(
            &options,
            "cell_clone",
            json!({"original_id": source, "deep": deep}),
            caller,
        )
        .await
    };

    // Edges: the limit clones, one more is refused, shallow and deep alike.
    let wide = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let child = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    seed_items(&pool, wide, child, "a", limit).await;
    for deep in [false, true] {
        assert_rpc_ok(clone(wide, deep, &owner).await);
    }
    seed_items(&pool, wide, child, "b", 1).await;
    let before = count_cells(&pool).await;
    for deep in [false, true] {
        let (status, reason) = refusal(&clone(wide, deep, &owner).await);
        assert_eq!((status, reason.as_str()), TOO_LARGE, "deep {deep}");
    }
    // A `kind` in the patch answers first, on both spines.
    let both = run(
        &options,
        "cell_clone",
        json!({"original_id": wide, "with_data_patch": {"kind": "x"}}),
        &owner,
    )
    .await;
    assert_eq!(refusal(&both), (400, "cell_kind_in_data".to_owned()));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");

    let fielded = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let seed_fields = async |prefix: &str, count: i32| {
        execute_sql(
            &pool,
            "INSERT INTO cell_field (source_id, name, target_id)
             SELECT $1, $2::text || n::text, $3 FROM generate_series(1, $4::int) AS n",
            &[&fielded, &prefix, &child, &count],
        )
        .await;
    };
    seed_fields("a", limit).await;
    assert_rpc_ok(clone(fielded, false, &owner).await);
    seed_fields("b", 1).await;
    let (status, reason) = refusal(&clone(fielded, false, &owner).await);
    assert_eq!((status, reason.as_str()), TOO_LARGE);

    // Bytes: a child past half the bound clones once and not twice. It is
    // private, so a caller who can't view it weighs nothing.
    let source = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let parts = usize::try_from(CELL_CLONE_DATA_BYTES_MAX / 2 / 2000 + 1).unwrap();
    let created = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"kind": "note", "data": {"parts": vec!["x".repeat(2000); parts]}}),
            &owner,
        )
        .await,
    );
    let heavy = Uuid::parse_str(created["cell"]["id"].as_str().unwrap()).unwrap();
    seed_items(&pool, source, heavy, "a", 1).await;
    assert_rpc_ok(clone(source, true, &owner).await);
    // The root and the children share one total: each half fits alone.
    let patch = |key: &str| json!({key: vec!["x".repeat(2000); parts]});
    let halves = run(
        &options,
        "cell_clone",
        json!({"original_id": source, "deep": true, "with_data_patch": patch("more")}),
        &owner,
    )
    .await;
    let (status, reason) = refusal(&halves);
    assert_eq!((status, reason.as_str()), TOO_LARGE);
    seed_items(&pool, source, heavy, "b", 1).await;
    let (status, reason) = refusal(&clone(source, true, &owner).await);
    assert_eq!((status, reason.as_str()), TOO_LARGE);
    assert_rpc_ok(clone(source, false, &owner).await);
    assert_rpc_ok(clone(source, true, &cloner).await);

    // The root weighs with its patch, so cloning a clone can't grow a cell.
    let grown = assert_rpc_ok(
        run(
            &options,
            "cell_clone",
            json!({"original_id": child, "with_data_patch": patch("one")}),
            &owner,
        )
        .await,
    );
    let grown_again = run(
        &options,
        "cell_clone",
        json!({"original_id": grown["cell"]["id"], "with_data_patch": patch("two")}),
        &owner,
    )
    .await;
    let (status, reason) = refusal(&grown_again);
    assert_eq!((status, reason.as_str()), TOO_LARGE);

    // Tokens: no request can write an item past what one may hold, so it is
    // seeded by query. The object, the key and the array are the other three.
    let source = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let light = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let dense = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let set_ones = async |count: usize| {
        let data = json!({"n": vec![1; count]}).to_string();
        execute_sql(
            &pool,
            "UPDATE cell SET data = $2::text::jsonb WHERE id = $1",
            &[&dense, &data],
        )
        .await;
    };
    // the dense item is last, so one checked in the loop would leave cells written
    seed_items(&pool, source, light, "a", 1).await;
    seed_items(&pool, source, dense, "b", 1).await;
    set_ones(MAX_JSON_TOKENS - 3).await;
    assert_rpc_ok(clone(source, true, &owner).await);
    set_ones(MAX_JSON_TOKENS - 2).await;
    let before = count_cells(&pool).await;
    let (status, reason) = refusal(&clone(source, true, &owner).await);
    assert_eq!((status, reason.as_str()), TOO_LARGE);
    assert_eq!(count_cells(&pool).await, before, "nothing was written");
    // it is refused as the root too, and not where it isn't copied or viewed
    let (status, reason) = refusal(&clone(dense, false, &owner).await);
    assert_eq!((status, reason.as_str()), TOO_LARGE);
    assert_rpc_ok(clone(source, false, &owner).await);
    assert_rpc_ok(clone(source, true, &cloner).await);
}

/// Seed a public space with a post under it through the dispatcher, assert a
/// comment under the post lands with the space as its root (the live-root
/// control), then soft-delete the space. Returns the post id.
async fn seed_post_under_deleted_space(
    options: &PerformActionOptions,
    member: &AccountRow,
) -> Uuid {
    let create = |params: Value| run(options, "cell_create", params, member);
    let space =
        assert_rpc_ok(create(json!({"kind": "space", "data": {}, "visibility": "public"})).await);
    let space_id = space["cell"]["id"].clone();
    let post =
        assert_rpc_ok(create(json!({"kind": "post", "data": {}, "parent_id": space_id})).await);
    let post_id = post["cell"]["id"].clone();
    let comment =
        assert_rpc_ok(create(json!({"kind": "comment", "data": {}, "parent_id": post_id})).await);
    assert_eq!(comment["cell"]["root_id"], space_id, "live root: governed");
    assert_rpc_ok(run(options, "cell_delete", json!({"cell_id": space_id}), member).await);
    serde_json::from_value(post_id).unwrap()
}

#[tokio::test]
async fn create_under_a_deleted_root_is_not_found_without_an_authorizer() {
    let pool = DB.open().await;
    let options = options_with(&pool, None);
    let (member, _) = seed(&pool, "member").await;
    let post = seed_post_under_deleted_space(&options, &member).await;
    let before = count_cells(&pool).await;

    let refused = run(
        &options,
        "cell_create",
        json!({"kind": "comment", "data": {}, "parent_id": post}),
        &member,
    )
    .await;
    assert_eq!(refusal(&refused), (404, "cell_not_found".to_owned()));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");
}

#[tokio::test]
async fn create_under_a_deleted_root_never_reaches_the_authorizer() {
    let pool = DB.open().await;
    let authorizer = Arc::new(CountingAllow::default());
    let mounted: Arc<dyn CellCreateAuthorize> = Arc::<CountingAllow>::clone(&authorizer);
    let options = options_with(&pool, Some(mounted));
    let (member, _) = seed(&pool, "member").await;
    let post = seed_post_under_deleted_space(&options, &member).await;
    let before = count_cells(&pool).await;
    let calls_before = authorizer.calls.load(Ordering::SeqCst);

    let refused = run(
        &options,
        "cell_create",
        json!({"kind": "comment", "data": {}, "parent_id": post}),
        &member,
    )
    .await;
    assert_eq!(refusal(&refused), (404, "cell_not_found".to_owned()));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");
    assert_eq!(
        authorizer.calls.load(Ordering::SeqCst),
        calls_before,
        "the authorizer is not consulted"
    );
}

/// A validator call: the `kind` it got, and the `data`.
type KindAndData = (Option<String>, Value);

/// An authorizer that admits everything and records each call's
/// `(kind, parent_kind)`.
#[derive(Default)]
struct RecordingAllow {
    seen: Mutex<Vec<(Option<String>, Option<String>)>>,
}

impl CellCreateAuthorize for RecordingAllow {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        input: &'a CellCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellCreateVerdict, JsonrpcError>> {
        self.seen
            .lock()
            .unwrap()
            .push((input.kind.clone(), input.parent_kind.clone()));
        Box::pin(async { Ok(CellCreateVerdict::Allow) })
    }
}

#[tokio::test]
async fn the_hooks_see_the_cell_and_parent_kinds() {
    let pool = DB.open().await;
    let validated: Arc<Mutex<Vec<KindAndData>>> = Arc::default();
    let validator: CellDataValidator = {
        let validated = Arc::clone(&validated);
        Arc::new(move |kind, data| {
            validated
                .lock()
                .unwrap()
                .push((kind.map(str::to_owned), data.clone()));
            Ok(())
        })
    };
    let authorizer = Arc::new(RecordingAllow::default());
    let mounted: Arc<dyn CellCreateAuthorize> = Arc::<RecordingAllow>::clone(&authorizer);
    let options = options_from(
        &pool,
        CellSpecSetOptions {
            roles: test_roles(),
            validator: Some(validator),
            create_authorizer: Some(mounted),
            grant_create_authorizer: None,
            grant_revoke_authorizer: None,
        },
    );
    let (member, _) = seed(&pool, "member").await;
    let take_validated = || std::mem::take(&mut *validated.lock().unwrap());
    let take_authorized = || std::mem::take(&mut *authorizer.seen.lock().unwrap());
    let s = |v: &str| Some(v.to_owned());

    // create: the input's kind to the validator, the parent's to the authorizer
    let create = |params: Value| run(&options, "cell_create", params, &member);
    let space = assert_rpc_ok(create(json!({"kind": "space", "data": {"label": "s"}})).await);
    let space_id = space["cell"]["id"].clone();
    let post = assert_rpc_ok(
        create(json!({"kind": "post", "data": {"label": "p"}, "parent_id": space_id})).await,
    );
    let post_id = post["cell"]["id"].clone();
    let note = assert_rpc_ok(create(json!({"data": {}, "parent_id": post_id})).await);
    let note_id = note["cell"]["id"].clone();
    assert_rpc_ok(create(json!({"kind": "comment", "data": {}, "parent_id": note_id})).await);
    assert_eq!(
        take_validated(),
        [
            (s("space"), json!({"label": "s"})),
            (s("post"), json!({"label": "p"})),
            (None, json!({})),
            (s("comment"), json!({})),
        ]
    );
    assert_eq!(
        take_authorized(),
        [
            (s("space"), None),
            (s("post"), s("space")),
            (None, s("post")),
            (s("comment"), None),
        ],
        "a typeless parent hands over no kind"
    );

    // update: the existing cell's kind, and only when `data` is present
    let update = |params: Value| run(&options, "cell_update", params, &member);
    assert_rpc_ok(update(json!({"cell_id": post_id, "data": {"label": "p2"}})).await);
    assert_rpc_ok(update(json!({"cell_id": post_id, "visibility": "public"})).await);
    assert_eq!(take_validated(), [(s("post"), json!({"label": "p2"}))]);

    // clone: the source's kind for every row, each asked as a parentless create
    {
        let client = pool.get().await.unwrap();
        let space_id: Uuid = serde_json::from_value(space_id.clone()).unwrap();
        let post_id: Uuid = serde_json::from_value(post_id.clone()).unwrap();
        query_cell_item_insert(&client, space_id, "a0", post_id)
            .await
            .expect("attach child");
    }
    assert_rpc_ok(
        run(
            &options,
            "cell_clone",
            json!({"original_id": space_id, "deep": true, "with_data_patch": {"summary": "x"}}),
            &member,
        )
        .await,
    );
    assert_eq!(
        take_validated(),
        [
            (s("space"), json!({"label": "s", "summary": "x"})),
            (s("post"), json!({"label": "p2"})),
        ]
    );
    assert_eq!(take_authorized(), [(s("space"), None), (s("post"), None)]);
}

/// A patch that waits on the cell's row lock reads the editor's level after
/// the lock, so a revoke committed during the wait refuses it — a content
/// write and a patch with no content alike, since either answers the cell.
///
/// Folding the level into the locking `SELECT` would admit it: at READ
/// COMMITTED a lock that waited re-reads only the row it locked, while the
/// statement's subquery on `cell_grant` keeps its first snapshot.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_revoke_landing_during_a_patchs_lock_wait_refuses_the_patch() {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    for patch in [json!({"data": {"label": "edited"}}), json!({})] {
        let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
        assert_rpc_ok(
            run(
                &options,
                "cell_grant_create",
                json!({"cell_id": cell, "level": "editor",
                       "principal": {"kind": "actor", "actor_id": editor_actor}}),
                &owner,
            )
            .await,
        );
        let mut params = patch.clone();
        params["cell_id"] = json!(cell);
        // control: the grant admits the patch
        assert_rpc_ok(run(&options, "cell_update", params.clone(), &editor).await);
        let before = cell_revision(&pool, cell).await;

        // the revoke, holding the cell's row as `cell_grant_revoke` does
        let mut holder_client = pool.get().await.unwrap();
        let holder = holder_client.transaction().await.unwrap();
        holder
            .execute("SELECT 1 FROM cell WHERE id = $1 FOR SHARE", &[&cell])
            .await
            .unwrap();
        let revoked = holder
            .execute(
                "DELETE FROM cell_grant WHERE cell_id = $1 AND actor_id = $2",
                &[&cell, &editor_actor],
            )
            .await
            .unwrap();
        assert_eq!(revoked, 1);
        let holder_pid = fuz_testing::backend_pid(&holder).await;
        let write = tokio::spawn({
            let options = options.clone();
            let editor = editor.clone();
            async move { run(&options, "cell_update", params, &editor).await }
        });
        let waited = fuz_testing::until_blocked_by_or(
            &pool,
            holder_pid,
            || write.is_finished(),
            "the patch waits on the cell row the revoke holds",
        )
        .await;
        assert!(
            waited,
            "the patch didn't wait on the revoke ({patch}): {:?}",
            write.await
        );
        holder.commit().await.unwrap();

        let refused = write.await.unwrap();
        assert_eq!(
            refusal(&refused),
            (404, "cell_not_found".to_owned()),
            "{patch}"
        );
        assert_eq!(
            cell_revision(&pool, cell).await,
            before,
            "nothing was written ({patch})"
        );
    }
}

/// A revoke that meets a content write holding the cell's row waits for the
/// write's commit: the write read its level through the grant before the
/// revoke, so it lands first and the revoke answers after it, never ahead of
/// a write it should have ended.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_revoke_waits_on_a_content_write_holding_the_cells_row() {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (_editor, editor_actor) = seed(&pool, "editor").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let granted = assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": cell, "level": "editor",
                   "principal": {"kind": "actor", "actor_id": editor_actor}}),
            &owner,
        )
        .await,
    );
    let grant_id = granted["grant"]["id"].clone();
    let grants = || async {
        query_scalar::<i64>(
            &pool,
            "SELECT count(*) FROM cell_grant WHERE cell_id = $1",
            &[&cell],
        )
        .await
    };

    // the editor's content write, holding the cell's row past its level read
    let mut holder_client = pool.get().await.unwrap();
    let holder = holder_client.transaction().await.unwrap();
    holder
        .execute(
            "SELECT 1 FROM cell WHERE id = $1 FOR NO KEY UPDATE",
            &[&cell],
        )
        .await
        .unwrap();
    let holder_pid = fuz_testing::backend_pid(&holder).await;
    let revoke = tokio::spawn({
        let options = options.clone();
        let owner = owner.clone();
        async move {
            run(
                &options,
                "cell_grant_revoke",
                json!({"grant_id": grant_id}),
                &owner,
            )
            .await
        }
    });
    let waited = fuz_testing::until_blocked_by_or(
        &pool,
        holder_pid,
        || revoke.is_finished(),
        "the revoke waits on the cell row the write holds",
    )
    .await;
    assert!(
        waited,
        "the revoke didn't wait on the write: {:?}",
        revoke.await
    );
    assert_eq!(
        grants().await,
        1,
        "the grant stands while the write is open"
    );
    holder
        .execute(
            "UPDATE cell SET data = '{\"label\": \"v1\"}', revision = revision + 1,
               updated_at = NOW(), updated_by = $2
             WHERE id = $1",
            &[&cell, &editor_actor],
        )
        .await
        .unwrap();
    holder.commit().await.unwrap();

    let revoked = assert_rpc_ok(revoke.await.unwrap());
    assert_eq!(
        revoked["still_admitted"],
        json!(true),
        "the owner still manages"
    );
    assert_eq!(grants().await, 0, "the revoke landed after the write");
    let label: String = query_scalar(
        &pool,
        "SELECT data->>'label' FROM cell WHERE id = $1",
        &[&cell],
    )
    .await;
    assert_eq!(label, "v1", "the write landed first");
}

async fn cell_revision(pool: &Pool, cell: Uuid) -> i64 {
    query_scalar(
        pool,
        "SELECT revision::int8 FROM cell WHERE id = $1",
        &[&cell],
    )
    .await
}

/// `revision`, `updated_at` and `updated_by` move together: once for each
/// content write, a write of the value already there included, and not for a
/// removal of nothing, a visibility or grant change, an empty patch or a
/// delete.
#[tokio::test]
async fn a_content_write_moves_the_three_stamps_and_nothing_else_does() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let target = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let granted = assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": cell, "level": "editor",
                   "principal": {"kind": "actor", "actor_id": editor_actor}}),
            &owner,
        )
        .await,
    );
    let grant_id = granted["grant"]["id"].clone();

    let (p1, p2) = ("a", "b");
    let by_owner = (&owner, owner_actor);
    let by_editor = (&editor, editor_actor);
    let by_admin = (&admin, admin_actor);
    let data = json!({"cell_id": cell, "data": {"label": "a"}});
    let path = json!({"cell_id": cell, "path": "/stamps"});
    let field = json!({"source_id": cell, "name": "tag", "target_id": target});
    let no_field = json!({"source_id": cell, "name": "tag"});
    let insert = json!({"list_id": cell, "item_id": target, "position": p1});
    let shift = json!({"list_id": cell, "position": p1, "new_position": p2});
    let stay = json!({"list_id": cell, "position": p2, "new_position": p2});
    let no_item = json!({"list_id": cell, "position": p2});
    let share = json!({"cell_id": cell, "level": "viewer",
                       "principal": {"kind": "actor", "actor_id": admin_actor}});
    let publish = json!({"cell_id": cell, "visibility": "public"});
    let writes = [
        ("data", by_editor, "cell_update", data.clone(), true),
        ("the same data", by_editor, "cell_update", data, true),
        ("a path", by_admin, "cell_update", path.clone(), true),
        ("the same path", by_admin, "cell_update", path, true),
        (
            "a path cleared",
            by_admin,
            "cell_update",
            json!({"cell_id": cell, "path": null}),
            true,
        ),
        (
            "data with a visibility",
            by_owner,
            "cell_update",
            json!({"cell_id": cell, "data": {"label": "b"}, "visibility": "private"}),
            true,
        ),
        ("a field", by_editor, "cell_field_set", field.clone(), true),
        (
            "the same field target",
            by_editor,
            "cell_field_set",
            field,
            true,
        ),
        (
            "a field removed",
            by_editor,
            "cell_field_remove",
            no_field.clone(),
            true,
        ),
        (
            "no field removed",
            by_editor,
            "cell_field_remove",
            no_field,
            false,
        ),
        ("an item", by_editor, "cell_item_insert", insert, true),
        ("an item moved", by_editor, "cell_item_move", shift, true),
        (
            "an item moved in place",
            by_editor,
            "cell_item_move",
            stay,
            true,
        ),
        (
            "an item removed",
            by_editor,
            "cell_item_remove",
            no_item.clone(),
            true,
        ),
        (
            "no item removed",
            by_editor,
            "cell_item_remove",
            no_item,
            false,
        ),
        (
            "an empty patch",
            by_editor,
            "cell_update",
            json!({"cell_id": cell}),
            false,
        ),
        (
            "a visibility change",
            by_owner,
            "cell_update",
            publish.clone(),
            false,
        ),
        (
            "the same visibility",
            by_editor,
            "cell_update",
            publish,
            false,
        ),
        ("a grant", by_owner, "cell_grant_create", share, false),
        (
            "a grant revoked",
            by_owner,
            "cell_grant_revoke",
            json!({"grant_id": grant_id}),
            false,
        ),
        (
            "a delete",
            by_owner,
            "cell_delete",
            json!({"cell_id": cell}),
            false,
        ),
    ];

    // before each write the stamps are an old edit's, by none of the callers
    let last_writer = Uuid::from_u128(0xb);
    let client = pool.get().await.unwrap();
    let mut revision = 0;
    for (what, (account, actor), method, params, moves) in writes {
        client
            .execute(
                "UPDATE cell SET updated_at = '2001-01-01T00:00:00Z', updated_by = $2
                 WHERE id = $1",
                &[&cell, &last_writer],
            )
            .await
            .unwrap();
        let answer = run(&options, method, params, account).await;
        assert!(answer.is_ok(), "{what}: {answer:?}");
        revision += i32::from(moves);
        let row = client
            .query_one(
                "SELECT revision, updated_at >= created_at, updated_by FROM cell WHERE id = $1",
                &[&cell],
            )
            .await
            .unwrap();
        let stamps: (i32, bool, Option<Uuid>) = (row.get(0), row.get(1), row.get(2));
        let writer = if moves { actor } else { last_writer };
        assert_eq!(stamps, (revision, moves, Some(writer)), "{what}");
    }
}

/// The `revision` a content write answers: on the cell a `cell_update` answers,
/// beside the answer of a field or item write.
fn answered_revision(answer: &Value) -> &Value {
    answer
        .pointer("/cell/revision")
        .unwrap_or_else(|| &answer["revision"])
}

/// Each content write holds its cell to an `expected_revision`: at any other,
/// behind or ahead, it answers 409 with the cell's revision and writes nothing,
/// a write that would move nothing included; at the cell's own it lands, and
/// answers the revision it leaves, the next write's `expected_revision`.
#[tokio::test]
async fn a_content_write_holds_its_cell_to_an_expected_revision() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let target = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let no_field = json!({"source_id": cell, "name": "tag"});
    let no_item = json!({"list_id": cell, "position": "b"});
    let writes = [
        (
            "cell_update",
            json!({"cell_id": cell, "data": {"label": "a"}}),
            true,
        ),
        ("cell_update", json!({"cell_id": cell}), false),
        (
            "cell_update",
            json!({"cell_id": cell, "visibility": "public"}),
            false,
        ),
        (
            "cell_field_set",
            json!({"source_id": cell, "name": "tag", "target_id": target}),
            true,
        ),
        ("cell_field_remove", no_field.clone(), true),
        ("cell_field_remove", no_field, false),
        (
            "cell_item_insert",
            json!({"list_id": cell, "item_id": target, "position": "a"}),
            true,
        ),
        (
            "cell_item_move",
            json!({"list_id": cell, "position": "a", "new_position": "b"}),
            true,
        ),
        ("cell_item_remove", no_item.clone(), true),
        ("cell_item_remove", no_item, false),
    ];
    // the cell with its fields and items, all a write here can change
    let read =
        || async { assert_rpc_ok(run(&options, "cell_get", json!({"id": cell}), &owner).await) };

    // start above 0, so there is a revision behind the cell's to expect
    let first = json!({"cell_id": cell, "data": {}});
    assert_rpc_ok(run(&options, "cell_update", first, &owner).await);
    let mut revision = 1;
    for (method, params, moves) in &writes {
        let expecting = |expected: i32| {
            let mut params = params.clone();
            params["expected_revision"] = json!(expected);
            run(&options, method, params, &owner)
        };
        let before = read().await;
        for wrong in [0, revision - 1, revision + 1, i32::MAX] {
            assert_eq!(
                refusal_body(&expecting(wrong).await),
                (
                    409,
                    json!({
                        "code": -32004,
                        "message": "cell has changed since expected_revision",
                        "data": {"reason": "cell_revision_conflict", "current_revision": revision},
                    })
                ),
                "{method} {params} at {wrong}"
            );
        }
        assert_eq!(read().await, before, "a refused {method} wrote");

        let answer = assert_rpc_ok(expecting(revision).await);
        revision += i32::from(*moves);
        assert_eq!(
            answered_revision(&answer),
            &json!(revision),
            "{method} {params}"
        );
        assert_eq!(
            cell_revision(&pool, cell).await,
            i64::from(revision),
            "{method} {params}"
        );
    }

    // without one, the same writes land at any revision and answer it too
    for (method, params, moves) in writes {
        let answer = assert_rpc_ok(run(&options, method, params.clone(), &owner).await);
        revision += i32::from(moves);
        assert_eq!(
            answered_revision(&answer),
            &json!(revision),
            "{method} {params}, unchecked"
        );
    }
}

/// An `expected_revision` is checked once the caller is known to edit the cell
/// and before anything else the write decides on it: a caller who can't edit
/// gets the 404 a missing cell gives, never a 409 telling them it exists, and
/// one who can hears of the conflict before the write's own refusals. A value
/// no cell can be at is `invalid_params`, ahead of every gate.
#[tokio::test]
async fn an_expected_revision_is_checked_after_the_edit_gate_and_before_the_rest() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let listed = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let hidden = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": cell, "level": "editor",
                   "principal": {"kind": "actor", "actor_id": editor_actor}}),
            &owner,
        )
        .await,
    );
    let writes = |cell: Uuid| {
        [
            ("cell_update", json!({"cell_id": cell, "data": {}})),
            (
                "cell_field_set",
                json!({"source_id": cell, "name": "tag", "target_id": listed}),
            ),
            (
                "cell_field_remove",
                json!({"source_id": cell, "name": "tag"}),
            ),
            (
                "cell_item_insert",
                json!({"list_id": cell, "item_id": listed, "position": "a"}),
            ),
            (
                "cell_item_move",
                json!({"list_id": cell, "position": "a", "new_position": "b"}),
            ),
            (
                "cell_item_remove",
                json!({"list_id": cell, "position": "a"}),
            ),
        ]
    };
    let expecting = |method, mut params: Value, expected: Value, who| {
        params["expected_revision"] = expected;
        run(&options, method, params, who)
    };

    // a stranger on a private cell and on one they view, and a missing cell
    for target in [cell, listed, Uuid::new_v4()] {
        for (method, params) in writes(target) {
            let what = format!("{method} {target}");
            let stale = expecting(method, params.clone(), json!(7), &stranger).await;
            assert_eq!(
                refusal(&stale),
                (404, "cell_not_found".to_owned()),
                "{what}"
            );
            // no wording tells the masked refusal from one that expected nothing
            let plain = run(&options, method, params.clone(), &stranger).await;
            assert_eq!(refusal_body(&stale), refusal_body(&plain), "{what}");
            for bad in [json!(null), json!(-1), json!(2_147_483_648_i64), json!("0")] {
                assert_invalid_params(
                    &expecting(method, params.clone(), bad.clone(), &stranger).await,
                    &format!("{what} expecting {bad}"),
                );
            }
        }
    }

    // the path gate reads no cell, so it answers before the conflict and after
    // the input's own grammar
    let path = json!({"cell_id": cell, "path": "/p"});
    assert_eq!(
        refusal(&expecting("cell_update", path.clone(), json!(7), &editor).await),
        (403, "cell_path_admin_only".to_owned())
    );
    assert_invalid_params(
        &expecting("cell_update", path, json!(-1), &editor).await,
        "a path write expecting -1",
    );

    // each of these the editor is refused at the right revision too
    for (method, params, own) in [
        (
            "cell_update",
            json!({"cell_id": cell, "visibility": "public"}),
            (403, "cell_visibility_manage_only"),
        ),
        (
            "cell_update",
            json!({"cell_id": cell, "data": {"kind": "x"}}),
            (400, "cell_kind_in_data"),
        ),
        (
            "cell_field_set",
            json!({"source_id": cell, "name": "tag", "target_id": hidden}),
            (404, "cell_not_found"),
        ),
        (
            "cell_item_insert",
            json!({"list_id": cell, "item_id": hidden, "position": "a"}),
            (404, "cell_not_found"),
        ),
        (
            "cell_item_move",
            json!({"list_id": cell, "position": "a", "new_position": "b"}),
            (404, "cell_not_found"),
        ),
    ] {
        assert_eq!(
            refusal(&expecting(method, params.clone(), json!(7), &editor).await),
            (409, "cell_revision_conflict".to_owned()),
            "{method} {params}"
        );
        assert_eq!(
            refusal(&expecting(method, params.clone(), json!(0), &editor).await),
            (own.0, own.1.to_owned()),
            "{method} {params}"
        );
    }
    assert_eq!(cell_revision(&pool, cell).await, 0, "nothing was written");
}

/// A patch that waits on the cell's row lock decides on the row the wait ended
/// with: an `expected_revision` right when it was sent is a conflict with the
/// write it waited for, or the 404 mask when the editor's grant went too, and
/// the visibility the cell had when it was sent is by then a change to it. A
/// check on a read before the lock would let each through.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_patch_decides_on_the_row_it_waited_for() {
    const WRITE: &str =
        "UPDATE cell SET data = '{\"label\": \"v1\"}', revision = revision + 1 WHERE id = $1";
    const PUBLISH: &str = "UPDATE cell SET visibility = 'public' WHERE id = $1";
    const UNSHARE: &str = "DELETE FROM cell_grant WHERE cell_id = $1";
    let pool = DB.postgres_only().open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let expecting = json!({"data": {"label": "v2"}, "expected_revision": 0});
    let resending = json!({"data": {"label": "v2"}, "visibility": "private"});
    let conflict = json!({"reason": "cell_revision_conflict", "current_revision": 1});
    let masked = json!({"reason": "cell_not_found"});
    let manage_only = json!({"reason": "cell_visibility_manage_only"});
    for (held, patch, refused) in [
        (&[WRITE][..], &expecting, (409, &conflict)),
        (&[WRITE, UNSHARE], &expecting, (404, &masked)),
        (&[PUBLISH], &resending, (403, &manage_only)),
    ] {
        let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
        assert_rpc_ok(
            run(
                &options,
                "cell_grant_create",
                json!({"cell_id": cell, "level": "editor",
                       "principal": {"kind": "actor", "actor_id": editor_actor}}),
                &owner,
            )
            .await,
        );
        let mut holder_client = pool.get().await.unwrap();
        let holder = holder_client.transaction().await.unwrap();
        for sql in held {
            assert_eq!(holder.execute(*sql, &[&cell]).await.unwrap(), 1, "{sql}");
        }
        let holder_pid = fuz_testing::backend_pid(&holder).await;
        let mut params = patch.clone();
        params["cell_id"] = json!(cell);
        let write = tokio::spawn({
            let options = options.clone();
            let editor = editor.clone();
            async move { run(&options, "cell_update", params, &editor).await }
        });
        let waited = fuz_testing::until_blocked_by_or(
            &pool,
            holder_pid,
            || write.is_finished(),
            "the patch waits on the cell row the holder wrote",
        )
        .await;
        assert!(
            waited,
            "the patch didn't wait ({held:?}): {:?}",
            write.await
        );
        holder.commit().await.unwrap();

        let (status, error) = refusal_body(&write.await.unwrap());
        assert_eq!((status, &error["data"]), refused, "{held:?}");
        let label: Option<String> = query_scalar(
            &pool,
            "SELECT data->>'label' FROM cell WHERE id = $1",
            &[&cell],
        )
        .await;
        assert_ne!(label.as_deref(), Some("v2"), "the patch landed ({held:?})");
    }
}

/// `cell_grant_revoke`'s `still_admitted` recompute reads the remaining
/// grants: a holder revoking their own actor grant stays admitted by a role
/// grant on the same cell.
#[tokio::test]
async fn self_revoke_with_a_remaining_role_grant_is_still_admitted() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (holder, holder_actor) = seed(&pool, "holder").await;
    grant_role(&pool, holder_actor, ROLE_MEMBER).await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let actor_grant = assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": cell, "level": "viewer",
                   "principal": {"kind": "actor", "actor_id": holder_actor}}),
            &owner,
        )
        .await,
    );
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": cell, "level": "viewer",
                   "principal": {"kind": "role", "role": ROLE_MEMBER}}),
            &owner,
        )
        .await,
    );
    let revoked = assert_rpc_ok(
        run(
            &options,
            "cell_grant_revoke",
            json!({"grant_id": actor_grant["grant"]["id"]}),
            &holder,
        )
        .await,
    );
    assert_eq!(revoked["still_admitted"], json!(true));
}

fn status_of(result: &RpcResult) -> u16 {
    match result {
        Err(error) => {
            let status = fuz_http::jsonrpc_error_code_to_http_status(error.code);
            status.as_u16()
        }
        Ok(_) => 200,
    }
}

/// Put `bytes` on behalf of `holder` (`None` = a system put); returns the
/// wire hash.
async fn put_fact(pool: &Pool, bytes: &[u8], holder: Option<Uuid>) -> String {
    PgFactStore::new(pool.clone())
        .put(
            bytes,
            PutOptions {
                content_type: None,
                refs: None,
                holder,
            },
        )
        .await
        .expect("put fact")
        .to_prefixed()
}

/// A well-formed hash no fact is stored under.
fn unstored_hash() -> String {
    format!("blake3:{}", "e".repeat(64))
}

/// Seed a cell owned by `created_by` with the given `data` — a raw insert, so
/// no admission runs (the way seeds and pre-existing rows got their refs).
async fn seed_cell_with_data(
    pool: &Pool,
    data: &Value,
    visibility: CellVisibility,
    created_by: Uuid,
) -> Uuid {
    let client = pool.get().await.unwrap();
    query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("note"),
            visibility: Some(visibility),
            created_by: Some(created_by),
            ..CellCreateQueryInput::new(data)
        },
    )
    .await
    .expect("seed cell")
    .id
}

/// The whole wire error of a refused call, for comparing two refusals.
fn refusal_body(result: &RpcResult) -> (u16, Value) {
    match result {
        Err(error) => {
            let status = fuz_http::jsonrpc_error_code_to_http_status(error.code);
            (status.as_u16(), serde_json::to_value(error).expect("error"))
        }
        Ok(_) => panic!("expected a refusal, got Ok"),
    }
}

/// The sorted refs of every live cell `created_by` wrote.
async fn refs_created_by(pool: &Pool, created_by: Uuid) -> Vec<Vec<String>> {
    let rows = pool
        .get()
        .await
        .unwrap()
        .query(
            "SELECT COALESCE(refs, '{}') FROM cell WHERE created_by = $1 ORDER BY refs",
            &[&created_by],
        )
        .await
        .unwrap();
    rows.iter().map(|r| r.get(0)).collect()
}

const NOT_HELD: (u16, &str) = (403, "cell_ref_not_held");

fn not_held(result: &RpcResult) -> bool {
    refusal(result) == (NOT_HELD.0, NOT_HELD.1.to_owned())
}

#[tokio::test]
async fn create_admits_a_new_ref_only_for_a_holder() {
    let pool = DB_WITH_FACTS.open().await;
    let options = options_with(&pool, None);
    let (alice, alice_actor) = seed(&pool, "alice").await;
    let (bob, bob_actor) = seed(&pool, "bob").await;
    let uploaded = put_fact(&pool, b"alice's photo", Some(alice_actor)).await;
    let seeded = put_fact(&pool, b"seeded bytes", None).await;
    let unstored = unstored_hash();
    let before = count_cells(&pool).await;

    // Bob names a stored fact he never put, and a hash nothing is stored
    // under: both refused, with one identical answer — no existence oracle.
    let stored_refusal = run(
        &options,
        "cell_create",
        json!({"data": {"cover": uploaded}, "visibility": "public"}),
        &bob,
    )
    .await;
    let unstored_refusal = run(
        &options,
        "cell_create",
        json!({"data": {"cover": unstored}, "visibility": "public"}),
        &bob,
    )
    .await;
    assert!(not_held(&stored_refusal), "{:?}", refusal(&stored_refusal));
    assert_eq!(
        refusal_body(&stored_refusal),
        refusal_body(&unstored_refusal)
    );
    // A system-put fact has no holder at all.
    let seeded_refusal = run(
        &options,
        "cell_create",
        json!({"data": {"files": [seeded]}}),
        &bob,
    )
    .await;
    assert!(not_held(&seeded_refusal));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");

    // The uploader holds it.
    let created = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"data": {"cover": uploaded}, "visibility": "public"}),
            &alice,
        )
        .await,
    );
    assert_eq!(created["cell"]["refs"], json!([uploaded]));

    // Bob puts identical bytes himself: possession, so he holds it too.
    assert_eq!(
        put_fact(&pool, b"alice's photo", Some(bob_actor)).await,
        uploaded
    );
    assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"data": {"cover": uploaded}}),
            &bob,
        )
        .await,
    );

    // A hash inside prose is not a ref, so it needs no holding.
    let prose = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"data": {"body": format!("see {seeded} and ![x]({unstored})")}}),
            &bob,
        )
        .await,
    );
    assert_eq!(prose["cell"]["refs"], Value::Null);
}

/// The orphan sweep's one-hour cutoff, read off the database's clock.
async fn an_hour_ago(client: &impl deadpool_postgres::GenericClient) -> String {
    client
        .query_one("SELECT (NOW() - INTERVAL '1 hour')::text", &[])
        .await
        .unwrap()
        .get(0)
}

/// Run the orphan sweep the way an admin delete does, past a one-hour cutoff,
/// returning the swept hashes (the query's hash order).
async fn sweep_orphans_past_an_hour(pool: &Pool) -> Vec<String> {
    let client = pool.get().await.unwrap();
    let cutoff = an_hour_ago(&client).await;
    query_orphan_facts_delete(&client, &[], &cutoff)
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.hash)
        .collect()
}

/// Backdate every `fact` and `fact_holder` row two days, past the sweep's
/// one-hour cutoff.
async fn age_fact_rows(pool: &Pool) {
    for table in ["fact", "fact_holder"] {
        execute_sql(
            pool,
            &format!("UPDATE {table} SET created_at = NOW() - INTERVAL '2 days'"),
            &[],
        )
        .await;
    }
}

async fn fact_exists(pool: &Pool, hash: &str) -> bool {
    query_scalar(
        pool,
        "SELECT EXISTS (SELECT 1 FROM fact WHERE hash = $1)",
        &[&hash],
    )
    .await
}

/// A write admitting a ref to an old orphan, then held before its cell
/// insert, against a sweep: the sweep skips the fact the write holds, so the
/// write commits a ref to a live fact.
///
/// The hold is a lock on `cell` in `EXCLUSIVE` mode, which queues the insert
/// and admits the sweep's plain reads of the table. Without admission's lock
/// on the fact row the sweep deleted the fact under the admitted write, which
/// then committed a ref to it.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_sweep_skips_a_fact_a_write_is_admitting() {
    let pool = DB_WITH_FACTS.postgres_only().open().await;
    let options = options_with(&pool, None);
    let (alice, alice_actor) = seed(&pool, "alice").await;
    let photo = put_fact(&pool, b"alice's old photo", Some(alice_actor)).await;
    age_fact_rows(&pool).await;

    let mut hold_client = pool.get().await.unwrap();
    let hold = hold_client.transaction().await.unwrap();
    hold.batch_execute("LOCK TABLE cell IN EXCLUSIVE MODE")
        .await
        .unwrap();
    let hold_pid = fuz_testing::backend_pid(&hold).await;
    let write = tokio::spawn({
        let options = options.clone();
        let photo = photo.clone();
        async move {
            run(
                &options,
                "cell_create",
                json!({"data": {"cover": photo}}),
                &alice,
            )
            .await
        }
    });
    let queued = fuz_testing::until_blocked_by_or(
        &pool,
        hold_pid,
        || write.is_finished(),
        "the write queues its cell insert behind the hold",
    )
    .await;
    assert!(
        queued,
        "the write finished before its insert: {:?}",
        write.await
    );

    // the write holds the fact: the sweep skips it, waiting on nothing
    assert_eq!(
        sweep_orphans_past_an_hour(&pool).await,
        Vec::<String>::new()
    );
    hold.commit().await.unwrap();
    let created = assert_rpc_ok(write.await.unwrap());
    assert_eq!(created["cell"]["refs"], json!([photo]));
    assert!(
        fact_exists(&pool, &photo).await,
        "the referenced fact is live"
    );
    // and a later sweep keeps it: it's referenced now
    assert_eq!(
        sweep_orphans_past_an_hour(&pool).await,
        Vec::<String>::new()
    );
}

/// A write reaching a fact a sweep has deleted but not committed: the write
/// waits on the fact row, then reads possession after the sweep's cascade
/// took the holder rows, and is refused.
///
/// Without admission's lock the write read the uncommitted sweep's holder
/// rows as still there, admitted the ref, and committed it after the sweep
/// deleted the fact.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_write_waits_out_a_sweep_and_is_refused_its_fact() {
    let pool = DB_WITH_FACTS.postgres_only().open().await;
    let options = options_with(&pool, None);
    let (alice, alice_actor) = seed(&pool, "alice").await;
    let photo = put_fact(&pool, b"alice's old photo", Some(alice_actor)).await;
    age_fact_rows(&pool).await;
    let before = count_cells(&pool).await;

    let mut sweep_client = pool.get().await.unwrap();
    let sweep = sweep_client.transaction().await.unwrap();
    let cutoff = an_hour_ago(&sweep).await;
    let swept = query_orphan_facts_delete(&sweep, &[], &cutoff)
        .await
        .unwrap();
    assert_eq!(swept.len(), 1);
    assert_eq!(swept[0].hash, photo);
    let sweep_pid = fuz_testing::backend_pid(&sweep).await;
    let write = tokio::spawn({
        let options = options.clone();
        let photo = photo.clone();
        async move {
            run(
                &options,
                "cell_create",
                json!({"data": {"cover": photo}}),
                &alice,
            )
            .await
        }
    });
    let waited = fuz_testing::until_blocked_by_or(
        &pool,
        sweep_pid,
        || write.is_finished(),
        "the write waits on the fact row the sweep deleted",
    )
    .await;
    assert!(
        waited,
        "the write didn't wait on the sweep: {:?}",
        write.await
    );
    sweep.commit().await.unwrap();

    let refused = write.await.unwrap();
    assert!(not_held(&refused), "{:?}", refusal(&refused));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");
    assert!(!fact_exists(&pool, &photo).await);
}

/// A sweep reaching a fact whose holder's account a purge holds waits the
/// purge out, rather than cascading into `fact_holder` rows the purge's own
/// cascade deletes in another order.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_sweep_waits_out_a_purge_of_a_holder() {
    let pool = DB_WITH_FACTS.postgres_only().open().await;
    let (alice, alice_actor) = seed(&pool, "alice").await;
    let photo = put_fact(&pool, b"alice's old photo", Some(alice_actor)).await;
    age_fact_rows(&pool).await;

    let mut purge_client = pool.get().await.unwrap();
    let purge = purge_client.transaction().await.unwrap();
    assert!(
        fuz_auth::account_queries::query_account_lock_for_purge(&purge, &alice.id)
            .await
            .unwrap()
    );
    let purge_pid = fuz_testing::backend_pid(&purge).await;
    let sweep = tokio::spawn({
        let pool = pool.clone();
        async move { sweep_orphans_past_an_hour(&pool).await }
    });
    let waited = fuz_testing::until_blocked_by_or(
        &pool,
        purge_pid,
        || sweep.is_finished(),
        "the sweep waits on the purged holder's account",
    )
    .await;
    assert!(
        waited,
        "the sweep didn't wait on the purge: {:?}",
        sweep.await
    );
    purge
        .execute("DELETE FROM account WHERE id = $1", &[&alice.id])
        .await
        .unwrap();
    purge.commit().await.unwrap();

    // the purge took the holder row; the orphan still goes
    assert_eq!(sweep.await.unwrap(), vec![photo.clone()]);
    assert!(!fact_exists(&pool, &photo).await);
}

#[tokio::test]
async fn a_sweep_between_a_reupload_and_its_cell_write_keeps_the_fact() {
    // An old orphan re-uploaded (a dedup hit: the `fact` row keeps its old
    // `created_at`) must survive a sweep that runs before the cell write
    // naming it — else the sweep cascades the fresh holder row away and the
    // write is refused as unheld.
    let pool = DB_WITH_FACTS.open().await;
    let options = options_with(&pool, None);
    let (alice, alice_actor) = seed(&pool, "alice").await;
    let (bob, bob_actor) = seed(&pool, "bob").await;
    let photo = put_fact(&pool, b"alice's photo", Some(alice_actor)).await;
    let draft = put_fact(&pool, b"alice's draft", Some(alice_actor)).await;
    let stale = put_fact(&pool, b"alice's stale file", Some(alice_actor)).await;
    age_fact_rows(&pool).await;

    // Bob re-uploads the photo; Alice repeats her put of the draft.
    assert_eq!(
        put_fact(&pool, b"alice's photo", Some(bob_actor)).await,
        photo
    );
    assert_eq!(
        put_fact(&pool, b"alice's draft", Some(alice_actor)).await,
        draft
    );
    assert_eq!(sweep_orphans_past_an_hour(&pool).await, vec![stale.clone()]);

    // Both writes land after the sweep.
    let bobs = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"data": {"cover": photo}}),
            &bob,
        )
        .await,
    );
    assert_eq!(bobs["cell"]["refs"], json!([photo]));
    let alices = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"data": {"file": draft}}),
            &alice,
        )
        .await,
    );
    assert_eq!(alices["cell"]["refs"], json!([draft]));
    // The swept fact took its possession with it.
    let gone = run(
        &options,
        "cell_create",
        json!({"data": {"file": stale}}),
        &alice,
    )
    .await;
    assert!(not_held(&gone), "{:?}", refusal(&gone));
}

#[tokio::test]
async fn update_keeps_existing_refs_and_refuses_new_unheld_ones() {
    let pool = DB_WITH_FACTS.open().await;
    let options = options_with(&pool, None);
    let (bob, bob_actor) = seed(&pool, "bob").await;
    let (_, alice_actor) = seed(&pool, "alice").await;
    let seeded = put_fact(&pool, b"seeded bytes", None).await;
    let alices = put_fact(&pool, b"alice's file", Some(alice_actor)).await;
    let bobs = put_fact(&pool, b"bob's file", Some(bob_actor)).await;
    // Bob owns a cell already carrying a ref he doesn't hold (a seed).
    let cell = seed_cell_with_data(
        &pool,
        &json!({"cover": seeded}),
        CellVisibility::Private,
        bob_actor,
    )
    .await;

    // Keeping it — beside an edit, beside a ref he does hold — is admitted.
    let kept = assert_rpc_ok(
        run(
            &options,
            "cell_update",
            json!({"cell_id": cell, "data": {"cover": seeded, "label": "edited", "file": bobs}}),
            &bob,
        )
        .await,
    );
    let mut expected = vec![seeded.clone(), bobs.clone()];
    expected.sort();
    assert_eq!(kept["cell"]["refs"], json!(expected));

    // Adding one he doesn't hold is refused, and the cell is unchanged.
    for added in [alices.clone(), unstored_hash()] {
        let refused = run(
            &options,
            "cell_update",
            json!({"cell_id": cell, "data": {"cover": seeded, "file": added}}),
            &bob,
        )
        .await;
        assert!(not_held(&refused), "{:?}", refusal(&refused));
    }
    // Dropping a ref and adding it back is a new ref — the base is what the
    // cell carries now.
    assert_rpc_ok(
        run(
            &options,
            "cell_update",
            json!({"cell_id": cell, "data": {"label": "dropped"}}),
            &bob,
        )
        .await,
    );
    let restored = run(
        &options,
        "cell_update",
        json!({"cell_id": cell, "data": {"cover": seeded}}),
        &bob,
    )
    .await;
    assert!(not_held(&restored));
    // A visibility-only update writes no data and reads no holders.
    assert_rpc_ok(
        run(
            &options,
            "cell_update",
            json!({"cell_id": cell, "visibility": "public"}),
            &bob,
        )
        .await,
    );
}

#[tokio::test]
async fn clone_carries_source_refs_per_row_without_holding() {
    let pool = DB_WITH_FACTS.open().await;
    let options = options_with(&pool, None);
    let (_, alice_actor) = seed(&pool, "alice").await;
    let (bob, bob_actor) = seed(&pool, "bob").await;
    let cover = put_fact(&pool, b"cover bytes", Some(alice_actor)).await;
    let attachment = put_fact(&pool, b"attachment bytes", Some(alice_actor)).await;
    let source = seed_cell_with_data(
        &pool,
        &json!({"cover": cover}),
        CellVisibility::Public,
        alice_actor,
    )
    .await;
    let child = seed_cell_with_data(
        &pool,
        &json!({"file": attachment}),
        CellVisibility::Public,
        alice_actor,
    )
    .await;
    query_cell_item_insert(&pool.get().await.unwrap(), source, "a0", child)
        .await
        .expect("attach child");

    // Shallow: the root row carries the source's ref.
    assert_rpc_ok(run(&options, "cell_clone", json!({"original_id": source}), &bob).await);
    assert_eq!(
        refs_created_by(&pool, bob_actor).await,
        vec![vec![cover.clone()]]
    );

    // Deep: each child row is checked against its own source row, so the
    // child's ref — not on the root — is carried too.
    assert_rpc_ok(
        run(
            &options,
            "cell_clone",
            json!({"original_id": source, "deep": true}),
            &bob,
        )
        .await,
    );
    let mut refs = refs_created_by(&pool, bob_actor).await;
    refs.sort();
    let mut expected = vec![
        vec![cover.clone()],
        vec![cover.clone()],
        vec![attachment.clone()],
    ];
    expected.sort();
    assert_eq!(refs, expected);

    // A patch introducing an unheld ref is refused, and the deep clone's
    // already-written rows roll back with it.
    let before = count_cells(&pool).await;
    let patched = run(
        &options,
        "cell_clone",
        json!({"original_id": source, "deep": true, "with_data_patch": {"extra": unstored_hash()}}),
        &bob,
    )
    .await;
    assert!(not_held(&patched), "{:?}", refusal(&patched));
    // The child's ref is not on the root: carrying it onto the root through a
    // patch is a new ref there.
    let moved = run(
        &options,
        "cell_clone",
        json!({"original_id": source, "with_data_patch": {"extra": attachment}}),
        &bob,
    )
    .await;
    assert!(not_held(&moved));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");
}

#[tokio::test]
async fn a_global_admin_is_not_gated_on_refs() {
    let pool = DB_WITH_FACTS.open().await;
    let options = options_with(&pool, None);
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let (scoped_admin, scoped_actor) = seed(&pool, "scoped_admin").await;
    let space = seed_cell(&pool, "space", CellVisibility::Private, scoped_actor).await;
    grant_scoped_role(&pool, scoped_actor, ROLE_ADMIN, "space", space).await;
    let seeded = put_fact(&pool, b"seeded bytes", None).await;

    let created = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"data": {"cover": seeded}}),
            &admin,
        )
        .await,
    );
    assert_eq!(created["cell"]["refs"], json!([seeded]));
    // A scoped admin row is not the global grant.
    let scoped = run(
        &options,
        "cell_create",
        json!({"data": {"cover": seeded}}),
        &scoped_admin,
    )
    .await;
    assert!(not_held(&scoped));
}

#[tokio::test]
async fn a_new_ref_is_refused_without_the_fact_chain() {
    // The auth + cell chains alone: no `fact_holder` table, so nobody holds
    // anything — refused as unheld, not a failed query.
    let pool = DB.open().await;
    let options = options_with(&pool, None);
    let (bob, _) = seed(&pool, "bob").await;
    let refused = run(
        &options,
        "cell_create",
        json!({"data": {"cover": unstored_hash()}}),
        &bob,
    )
    .await;
    assert!(not_held(&refused), "{:?}", refusal(&refused));
    // A write with no refs is untouched.
    assert_rpc_ok(run(&options, "cell_create", json!({"data": {"n": 1}}), &bob).await);
}

#[tokio::test]
async fn ref_refusal_answers_after_the_masks_and_the_create_policy() {
    // Admission is the last gate: a hidden cell answers its 404 mask whatever
    // `data` names (so the refusal says nothing about a hidden cell's refs),
    // and the create policy answers ahead of it.
    let pool = DB_WITH_FACTS.open().await;
    let options = options(&pool);
    let (_, alice_actor) = seed(&pool, "alice").await;
    let (bob, _) = seed(&pool, "bob").await;
    let alices = put_fact(&pool, b"alice's private file", Some(alice_actor)).await;
    let hidden = seed_cell_with_data(
        &pool,
        &json!({"file": alices}),
        CellVisibility::Private,
        alice_actor,
    )
    .await;
    let unstored = unstored_hash();

    // update of a hidden cell: an unheld new ref and the hidden cell's own
    // ref both answer the mask
    for named in [unstored.clone(), alices.clone()] {
        let r = run(
            &options,
            "cell_update",
            json!({"cell_id": hidden, "data": {"file": named}}),
            &bob,
        )
        .await;
        assert_eq!(status_of(&r), 404, "update of a hidden cell naming {named}");
    }
    // create under a hidden parent
    let r = run(
        &options,
        "cell_create",
        json!({"data": {"file": unstored}, "parent_id": hidden}),
        &bob,
    )
    .await;
    assert_eq!(status_of(&r), 404, "create under a hidden parent");
    // clone of a hidden source with a patch
    let r = run(
        &options,
        "cell_clone",
        json!({"original_id": hidden, "with_data_patch": {"extra": unstored}}),
        &bob,
    )
    .await;
    assert_eq!(status_of(&r), 404, "clone of a hidden source");
    // the create policy answers first
    let r = run(
        &options,
        "cell_create",
        json!({"data": {"file": unstored}, "kind": "space"}),
        &bob,
    )
    .await;
    assert_eq!(
        refusal(&r),
        (403, "cell_create_forbidden".to_owned()),
        "policy before admission"
    );
}

// -- Grant-create authorizer ---------------------------------------------------

/// A grant authorizer answering `allow` and counting its calls.
struct CountingGrantAuthorize {
    allow: bool,
    calls: AtomicUsize,
}

impl CellGrantCreateAuthorize for CountingGrantAuthorize {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        _input: &'a CellGrantCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let allow = self.allow;
        Box::pin(async move { Ok(allow) })
    }
}

async fn count_grant_rows(pool: &Pool) -> (i64, i64) {
    let grants: i64 = query_scalar(pool, "SELECT count(*) FROM cell_grant", &[]).await;
    let audits: i64 = query_scalar(
        pool,
        "SELECT count(*) FROM audit_log WHERE event_type = 'cell_grant_create'",
        &[],
    )
    .await;
    (grants, audits)
}

/// The grant authorizer runs only for a manager past the spine's gates, and its
/// refusal writes nothing.
#[tokio::test]
async fn the_grant_authorizer_gates_a_manager_after_the_spine_gates() {
    let pool = DB.open().await;
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let (_, target) = seed(&pool, "target").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let grant = |level: &str| {
        json!({
            "cell_id": cell,
            "level": level,
            "principal": {"kind": "actor", "actor_id": target},
        })
    };

    let deny = Arc::new(CountingGrantAuthorize {
        allow: false,
        calls: AtomicUsize::new(0),
    });
    let deny_dyn: Arc<dyn CellGrantCreateAuthorize> = Arc::<CountingGrantAuthorize>::clone(&deny);
    let options = options_full(&pool, None, Some(deny_dyn));
    let masked = run(&options, "cell_grant_create", grant("viewer"), &stranger).await;
    assert_eq!(refusal(&masked), (404, "cell_not_found".to_owned()));
    let unknown_role = run(
        &options,
        "cell_grant_create",
        json!({"cell_id": cell, "level": "viewer", "principal": {"kind": "role", "role": "nobody"}}),
        &owner,
    )
    .await;
    assert_eq!(
        refusal(&unknown_role),
        (400, "cell_grant_unknown_role".to_owned())
    );
    assert_eq!(
        deny.calls.load(Ordering::SeqCst),
        0,
        "the hook sees only managers past the gates"
    );
    let refused = run(&options, "cell_grant_create", grant("viewer"), &owner).await;
    assert_eq!(
        refusal(&refused),
        (403, "cell_grant_not_authorized".to_owned())
    );
    assert_eq!(deny.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        count_grant_rows(&pool).await,
        (0, 0),
        "a refusal writes no grant and no audit"
    );

    // No authorizer: today's behavior.
    let open = options_full(&pool, None, None);
    assert_rpc_ok(run(&open, "cell_grant_create", grant("viewer"), &owner).await);
    assert_eq!(count_grant_rows(&pool).await, (1, 1));

    // A level change goes through it too.
    let refused = run(&options, "cell_grant_create", grant("editor"), &owner).await;
    assert_eq!(
        refusal(&refused),
        (403, "cell_grant_not_authorized".to_owned())
    );
    let allow = Arc::new(CountingGrantAuthorize {
        allow: true,
        calls: AtomicUsize::new(0),
    });
    let allow_dyn: Arc<dyn CellGrantCreateAuthorize> = Arc::<CountingGrantAuthorize>::clone(&allow);
    let allowing = options_full(&pool, None, Some(allow_dyn));
    let upserted =
        assert_rpc_ok(run(&allowing, "cell_grant_create", grant("editor"), &owner).await);
    assert_eq!(upserted["grant"]["level"], "editor");
    assert_eq!(allow.calls.load(Ordering::SeqCst), 1);
    assert_eq!(count_grant_rows(&pool).await, (1, 2));
}

// -- Grant-revoke authorizer ---------------------------------------------------

/// A revoke authorizer answering `allow`, recording every input it saw.
struct RecordingRevokeAuthorize {
    allow: bool,
    seen: Mutex<Vec<CellGrantRevokeAuthorizeInput>>,
}

impl RecordingRevokeAuthorize {
    fn new(allow: bool) -> Arc<Self> {
        Arc::new(Self {
            allow,
            seen: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl CellGrantRevokeAuthorize for RecordingRevokeAuthorize {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        input: &'a CellGrantRevokeAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        self.seen.lock().unwrap().push(input.clone());
        let allow = self.allow;
        Box::pin(async move { Ok(allow) })
    }
}

fn revoke_options(pool: &Pool, hook: &Arc<RecordingRevokeAuthorize>) -> PerformActionOptions {
    let hook: Arc<dyn CellGrantRevokeAuthorize> = Arc::<RecordingRevokeAuthorize>::clone(hook);
    options_all(pool, None, None, Some(hook))
}

/// The `cell_grant_revoke` audit rows' metadata, oldest first.
async fn revoke_audit_metadata(pool: &Pool) -> Vec<Value> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT metadata::text FROM audit_log WHERE event_type = 'cell_grant_revoke' ORDER BY seq",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| serde_json::from_str(row.get::<_, &str>(0)).unwrap())
        .collect()
}

async fn grant_exists(pool: &Pool, grant_id: &Value) -> bool {
    let id: Uuid = grant_id.as_str().unwrap().parse().unwrap();
    pool.get()
        .await
        .unwrap()
        .query_opt("SELECT 1 FROM cell_grant WHERE id = $1", &[&id])
        .await
        .unwrap()
        .is_some()
}

/// Owner-made grant on `cell`, returning its id.
async fn create_grant(
    options: &PerformActionOptions,
    owner: &AccountRow,
    cell: Uuid,
    principal: Value,
) -> Value {
    assert_rpc_ok(
        run(
            options,
            "cell_grant_create",
            json!({"cell_id": cell, "level": "viewer", "principal": principal}),
            owner,
        )
        .await,
    )["grant"]["id"]
        .clone()
}

/// No hook: a scope's would-be steward gets the 404 mask, as before the seam.
/// An allowing hook admits them — the row goes, and the audit row stamps
/// `steward: true` — after being asked with the grant's own fields.
#[tokio::test]
async fn the_revoke_authorizer_admits_a_scope_steward() {
    let pool = DB.open().await;
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (steward, _) = seed(&pool, "steward").await;
    let scope = Uuid::new_v4();
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let open = options_full(&pool, None, None);
    let grant_id = create_grant(
        &open,
        &owner,
        cell,
        json!({"kind": "role", "role": ROLE_MEMBER, "scope_id": scope}),
    )
    .await;
    let revoke = json!({"grant_id": grant_id});

    let unmounted = run(&open, "cell_grant_revoke", revoke.clone(), &steward).await;
    assert_eq!(
        refusal(&unmounted),
        (404, "cell_grant_not_found".to_owned())
    );
    assert!(grant_exists(&pool, &grant_id).await);

    let allow = RecordingRevokeAuthorize::new(true);
    let revoked = assert_rpc_ok(
        run(
            &revoke_options(&pool, &allow),
            "cell_grant_revoke",
            revoke,
            &steward,
        )
        .await,
    );
    assert_eq!(revoked["ok"], json!(true));
    assert_eq!(revoked["still_admitted"], json!(false));
    assert!(!grant_exists(&pool, &grant_id).await, "the grant is gone");
    let seen = allow.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let asked = &seen[0];
    assert_eq!(json!(asked.grant_id), grant_id);
    assert_eq!(asked.cell_id, cell);
    assert_eq!(asked.cell_created_by, Some(owner_actor));
    assert_eq!(asked.role, ROLE_MEMBER);
    assert_eq!(asked.scope_id, scope);
    assert_eq!(json!(asked.level), json!("viewer"));
    let audits = revoke_audit_metadata(&pool).await;
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0]["steward"], json!(true));
    assert_eq!(audits[0]["grant_id"], grant_id);
    assert!(audits[0].get("self").is_none());
}

/// A refusing hook answers the same 404 mask — no 403, no audit row, the grant
/// kept.
#[tokio::test]
async fn a_revoke_authorizer_refusal_is_the_404_mask() {
    let pool = DB.open().await;
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let deny = RecordingRevokeAuthorize::new(false);
    let options = revoke_options(&pool, &deny);
    let grant_id = create_grant(
        &options,
        &owner,
        cell,
        json!({"kind": "role", "role": ROLE_MEMBER, "scope_id": Uuid::new_v4()}),
    )
    .await;
    let refused = run(
        &options,
        "cell_grant_revoke",
        json!({"grant_id": grant_id}),
        &stranger,
    )
    .await;
    assert_eq!(refusal(&refused), (404, "cell_grant_not_found".to_owned()));
    assert_eq!(deny.calls(), 1);
    assert!(grant_exists(&pool, &grant_id).await, "the grant is kept");
    assert!(
        revoke_audit_metadata(&pool).await.is_empty(),
        "no audit row"
    );
}

/// A steward hook that admits after a level change lands on the grant it was
/// asked about — standing in for a concurrent `cell_grant_create` upsert
/// between the hook's read and the delete. It writes through the request's own
/// handle, which a real hook must never do; here that is the point.
struct LevelRaceRevokeAuthorize;

impl CellGrantRevokeAuthorize for LevelRaceRevokeAuthorize {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        input: &'a CellGrantRevokeAuthorizeInput,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        Box::pin(async move {
            assert!(
                matches!(db, ActionDb::Tx(_)),
                "the revoke hook runs in the request transaction"
            );
            db.execute(
                "UPDATE cell_grant SET level = 'editor' WHERE id = $1",
                &[&input.grant_id],
            )
            .await
            .unwrap();
            Ok(true)
        })
    }
}

/// A steward's revoke deletes the grant the hook decided on: when the grant's
/// level moved after the hook read it, the delete matches nothing and the
/// steward gets the 404 mask, no audit row — the grant kept at its old level.
#[tokio::test]
async fn a_steward_revoke_fences_the_delete_to_the_judged_level() {
    let pool = DB.open().await;
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (steward, _) = seed(&pool, "steward").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let hook: Arc<dyn CellGrantRevokeAuthorize> = Arc::new(LevelRaceRevokeAuthorize);
    let options = options_all(&pool, None, None, Some(hook));
    let grant_id = create_grant(
        &options,
        &owner,
        cell,
        json!({"kind": "role", "role": ROLE_MEMBER, "scope_id": Uuid::new_v4()}),
    )
    .await;

    let raced = run(
        &options,
        "cell_grant_revoke",
        json!({"grant_id": grant_id}),
        &steward,
    )
    .await;
    assert_eq!(refusal(&raced), (404, "cell_grant_not_found".to_owned()));
    assert!(grant_exists(&pool, &grant_id).await, "the grant is kept");
    assert!(
        revoke_audit_metadata(&pool).await.is_empty(),
        "no audit row"
    );
    // the hook's UPDATE rode the request transaction, so the refusal rolled it
    // back with everything else
    let id: Uuid = grant_id.as_str().unwrap().parse().unwrap();
    let level: String =
        query_scalar(&pool, "SELECT level FROM cell_grant WHERE id = $1", &[&id]).await;
    assert_eq!(level, "viewer", "the hook's level change rolled back");
}

/// The fence: an actor-shaped grant, a scopeless role grant, a manager's
/// revoke, a self-revoke, and a soft-deleted cell never reach the hook — even
/// an allowing one.
#[tokio::test]
async fn the_revoke_authorizer_is_fenced_to_scoped_role_grants_of_non_managers() {
    let pool = DB.open().await;
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let (holder, holder_actor) = seed(&pool, "holder").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let allow = RecordingRevokeAuthorize::new(true);
    let options = revoke_options(&pool, &allow);

    let actor_shaped = create_grant(
        &options,
        &owner,
        cell,
        json!({"kind": "actor", "actor_id": holder_actor}),
    )
    .await;
    let scopeless = create_grant(
        &options,
        &owner,
        cell,
        json!({"kind": "role", "role": ROLE_MEMBER}),
    )
    .await;
    for grant_id in [&actor_shaped, &scopeless] {
        let refused = run(
            &options,
            "cell_grant_revoke",
            json!({"grant_id": grant_id}),
            &stranger,
        )
        .await;
        assert_eq!(refusal(&refused), (404, "cell_grant_not_found".to_owned()));
    }
    assert_eq!(allow.calls(), 0, "neither grant shape reaches the hook");

    // self-revoke and a manager's revoke take their own paths
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_revoke",
            json!({"grant_id": actor_shaped}),
            &holder,
        )
        .await,
    );
    let scoped = create_grant(
        &options,
        &owner,
        cell,
        json!({"kind": "role", "role": ROLE_MEMBER, "scope_id": Uuid::new_v4()}),
    )
    .await;
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_revoke",
            json!({"grant_id": scoped}),
            &owner,
        )
        .await,
    );
    assert_eq!(
        allow.calls(),
        0,
        "a self-closer and a manager never consult it"
    );
    let audits = revoke_audit_metadata(&pool).await;
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[0]["self"], json!(true));
    for audit in &audits {
        assert!(audit.get("steward").is_none(), "{audit}");
    }

    // a soft-deleted cell 404s before the hook
    let scoped = create_grant(
        &options,
        &owner,
        cell,
        json!({"kind": "role", "role": ROLE_MEMBER, "scope_id": Uuid::new_v4()}),
    )
    .await;
    assert_rpc_ok(run(&options, "cell_delete", json!({"cell_id": cell}), &owner).await);
    let gone = run(
        &options,
        "cell_grant_revoke",
        json!({"grant_id": scoped}),
        &stranger,
    )
    .await;
    assert_eq!(refusal(&gone), (404, "cell_grant_not_found".to_owned()));
    assert_eq!(allow.calls(), 0, "a deleted cell never reaches the hook");
}

// -- Grant to a live actor -------------------------------------------------------

/// Soft-delete an account and its actors, as an account delete writes them
/// (the account row first).
async fn soft_delete_account(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    account_id: Uuid,
) -> Result<(), deadpool_postgres::tokio_postgres::Error> {
    client
        .execute(
            "UPDATE account SET deleted_at = NOW() WHERE id = $1",
            &[&account_id],
        )
        .await?;
    client
        .execute(
            "UPDATE actor SET deleted_at = NOW() WHERE account_id = $1",
            &[&account_id],
        )
        .await?;
    Ok(())
}

fn actor_grant(cell: Uuid, actor_id: Uuid) -> Value {
    json!({
        "cell_id": cell,
        "level": "viewer",
        "principal": {"kind": "actor", "actor_id": actor_id},
    })
}

/// A refusal's whole wire body (`code`, `message`, and `data` when present).
#[track_caller]
fn refusal_wire(result: &RpcResult) -> Value {
    match result {
        Err(error) => serde_json::to_value(error).unwrap(),
        Ok(output) => panic!("expected a refusal, got Ok: {output:?}"),
    }
}

/// An actor-shaped grant names a live actor: a missing one, a tombstoned one,
/// and one of a soft-deleted account are the same `404 actor not found` with
/// no `data`, ahead of the consumer's hook, writing no grant and no audit row;
/// a non-manager gets the cell mask whether the actor exists or not.
#[tokio::test]
async fn a_grant_to_a_missing_or_dead_actor_is_not_found_after_the_manage_mask() {
    let pool = DB.open().await;
    let hook = Arc::new(CountingGrantAuthorize {
        allow: true,
        calls: AtomicUsize::new(0),
    });
    let hook_dyn: Arc<dyn CellGrantCreateAuthorize> = Arc::<CountingGrantAuthorize>::clone(&hook);
    let options = options_full(&pool, None, Some(hook_dyn));
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let (_, live) = seed(&pool, "live").await;
    let (dead_account, dead) = seed(&pool, "dead").await;
    let (tombstoned_account, tombstoned) = seed(&pool, "tombstoned").await;
    let tombstoned_sibling = seed_extra_actor(&pool, tombstoned_account.id, "sibling").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": cell, "level": "editor", "principal": {"kind": "actor", "actor_id": editor_actor}}),
            &owner,
        )
        .await,
    );
    {
        let client = pool.get().await.unwrap();
        soft_delete_account(&client, dead_account.id).await.unwrap();
        client
            .execute(
                "UPDATE actor SET deleted_at = NOW() WHERE id = $1",
                &[&tombstoned],
            )
            .await
            .unwrap();
    }
    let hook_calls = hook.calls.load(Ordering::SeqCst);
    let before = count_grant_rows(&pool).await;

    let expected = json!({"code": -32003, "message": "actor not found"});
    for actor_id in [Uuid::nil(), Uuid::new_v4(), dead, tombstoned] {
        let refused = run(
            &options,
            "cell_grant_create",
            actor_grant(cell, actor_id),
            &owner,
        )
        .await;
        assert_eq!(refusal(&refused).0, 404, "{actor_id}");
        assert_eq!(
            refusal_wire(&refused),
            expected,
            "one body, no data: {actor_id}"
        );
    }
    assert_eq!(
        hook.calls.load(Ordering::SeqCst),
        hook_calls,
        "the hook never sees a dead actor"
    );
    assert_eq!(
        count_grant_rows(&pool).await,
        before,
        "a refusal writes no grant and no audit"
    );

    // A non-manager — a stranger, an editor-grant holder — gets the cell mask
    // whether the actor lives or not.
    for caller in [&stranger, &editor] {
        let to_live = run(
            &options,
            "cell_grant_create",
            actor_grant(cell, live),
            caller,
        )
        .await;
        let to_missing = run(
            &options,
            "cell_grant_create",
            actor_grant(cell, Uuid::nil()),
            caller,
        )
        .await;
        assert_eq!(refusal(&to_live), (404, "cell_not_found".to_owned()));
        assert_eq!(
            refusal_wire(&to_live),
            refusal_wire(&to_missing),
            "byte-identical for {}",
            caller.username
        );
    }

    // A live actor, and a live sibling of a tombstoned actor, are granted.
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            actor_grant(cell, live),
            &owner,
        )
        .await,
    );
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            actor_grant(cell, tombstoned_sibling),
            &owner,
        )
        .await,
    );
}

/// An admin managing a cell whose owner's account is soft-deleted hears the
/// actor's 404 for a grant to the owner's actor — the actor check comes before
/// the owner check — and a live owner's actor still hears the owner refusal.
#[tokio::test]
async fn a_grant_to_a_dead_owners_actor_is_not_found_before_the_owner_check() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;

    let live_owner = run(
        &options,
        "cell_grant_create",
        actor_grant(cell, owner_actor),
        &admin,
    )
    .await;
    assert_eq!(
        refusal(&live_owner),
        (400, "cell_grant_principal_is_owner".to_owned())
    );

    let client = pool.get().await.unwrap();
    soft_delete_account(&client, owner.id).await.unwrap();
    let dead_owner = run(
        &options,
        "cell_grant_create",
        actor_grant(cell, owner_actor),
        &admin,
    )
    .await;
    assert_eq!(
        refusal_wire(&dead_owner),
        json!({"code": -32003, "message": "actor not found"})
    );
}

/// A grant across an uncommitted delete of its grantee's account waits on the
/// account row, then sees the tombstone and is refused, writing nothing.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_grant_across_an_uncommitted_delete_of_its_grantee_is_refused() {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (grantee, grantee_actor) = seed(&pool, "grantee").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let (held, result, waited) = race!(
        &pool,
        first: |tx| soft_delete_account(&tx, grantee.id),
        second: run(&options, "cell_grant_create", actor_grant(cell, grantee_actor), &owner).await
    );
    held.expect("the delete");
    assert!(waited, "the grant waits on the tombstone's row lock");
    assert_eq!(
        refusal_wire(&result),
        json!({"code": -32003, "message": "actor not found"})
    );
    assert_eq!(count_grant_rows(&pool).await, (0, 0), "no grant, no audit");
}

/// A grant holds its grantee's account, then locks its caller's grants at its
/// commit. The last-admin guard, waiting on the grantee's account past the
/// caller's, holds none of those grants, so both finish.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_grant_between_two_admins_and_the_last_admin_guard_never_deadlock() {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool);
    let mut admins = [seed(&pool, "admin_a").await, seed(&pool, "admin_b").await];
    for (_, actor) in &admins {
        grant_role(&pool, *actor, ROLE_ADMIN).await;
    }
    // the guard reaches the caller's account first
    admins.sort_by_key(|(account, _)| account.id);
    let [(caller, caller_actor), (_, grantee_actor)] = admins;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, caller_actor).await;

    // Holding the cell's row stops the grant past its account locks and before
    // its commit.
    let mut holder_client = pool.get().await.unwrap();
    let holder = holder_client.transaction().await.unwrap();
    holder
        .execute("SELECT id FROM cell WHERE id = $1 FOR UPDATE", &[&cell])
        .await
        .expect("hold the cell");
    let mut guard_client = pool.get().await.unwrap();
    let guard_tx = guard_client.transaction().await.unwrap();

    let grants = run(
        &options,
        "cell_grant_create",
        actor_grant(cell, grantee_actor),
        &caller,
    );
    let guards = async {
        until_lock_waiters(&pool, 1, "the grant waits at the held cell").await;
        let counted =
            query_count_active_accounts_with_global_role_locked(&guard_tx, ROLE_ADMIN, None).await;
        guard_tx.rollback().await.expect("release");
        counted
    };
    let release = async {
        until_lock_waiters(&pool, 2, "the guard waits on the grant").await;
        holder.rollback().await.expect("release");
    };
    let (granted, counted, ()) = tokio::join!(grants, guards, release);
    assert_rpc_ok(granted);
    assert_eq!(counted.expect("the guard"), 2, "both admins");
}

/// The `(list_id, position, item_id)` slots of `parent`, read raw.
async fn item_slots(pool: &Pool, parent: Uuid) -> Vec<(String, Uuid)> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT position, item_id FROM cell_item WHERE list_id = $1 ORDER BY position",
            &[&parent],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

/// The count of `cell_item_move` audit rows.
async fn count_move_audits(pool: &Pool) -> i64 {
    query_scalar(
        pool,
        "SELECT count(*) FROM audit_log WHERE event_type = 'cell_item_move'",
        &[],
    )
    .await
}

/// `cell_item_move` reaches only the slots forward `cell_item_find` shows: an
/// editor moving a slot whose child is hidden from them, or soft-deleted, gets
/// the empty slot's body — `404 cell_item not found`, reason `cell_not_found`
/// — moving onto a free key and onto an occupied one alike (never
/// `cell_item_position_taken`), with the slot unchanged and no audit row. A
/// caller who can view the child moves it, and so does a global admin.
/// Occupancy stays visible by design: a listed slot moved onto a hidden
/// child's key is `position_taken`, and item and field removes of a hidden
/// edge answer `deleted: true`.
#[tokio::test]
async fn item_move_reaches_only_found_slots() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let (hider, hider_actor) = seed(&pool, "hider").await;
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let parent = seed_cell(&pool, "list", CellVisibility::Private, owner_actor).await;
    let hidden = seed_cell(&pool, "note", CellVisibility::Private, hider_actor).await;
    let visible = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let tombstoned = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    for grantee in [editor_actor, hider_actor] {
        assert_rpc_ok(
            run(
                &options,
                "cell_grant_create",
                json!({"cell_id": parent, "level": "editor",
                       "principal": {"kind": "actor", "actor_id": grantee}}),
                &owner,
            )
            .await,
        );
    }
    {
        let client = pool.get().await.unwrap();
        query_cell_item_insert(&client, parent, "a0", hidden)
            .await
            .unwrap();
        query_cell_item_insert(&client, parent, "b0", visible)
            .await
            .unwrap();
        query_cell_item_insert(&client, parent, "c0", tombstoned)
            .await
            .unwrap();
        query_cell_field_set(&client, parent, "link", hidden)
            .await
            .unwrap();
        assert!(query_cell_delete(&client, tombstoned).await.unwrap());
    }
    let slots_before = item_slots(&pool, parent).await;
    let move_slot = |caller: &AccountRow, from: &str, to: &str| {
        let params = json!({"list_id": parent, "position": from, "new_position": to});
        let options = &options;
        let caller = caller.clone();
        async move { run(options, "cell_item_move", params, &caller).await }
    };

    // the empty slot's answer, onto a free key and onto an occupied one
    let empty_slot = refusal_wire(&move_slot(&editor, "e0", "m0").await);
    assert_eq!(
        empty_slot,
        json!({"code": -32003, "message": "cell_item not found",
               "data": {"reason": "cell_not_found"}})
    );
    assert_eq!(
        refusal_wire(&move_slot(&editor, "e0", "b0").await),
        empty_slot
    );
    // a hidden child's slot answers the same, wherever it is moved
    for to in ["m0", "b0", "c0"] {
        assert_eq!(
            refusal_wire(&move_slot(&editor, "a0", to).await),
            empty_slot,
            "hidden slot onto {to}"
        );
    }
    // a soft-deleted child's slot too, even for the parent's owner
    for caller in [&editor, &owner] {
        for to in ["m0", "b0"] {
            assert_eq!(
                refusal_wire(&move_slot(caller, "c0", to).await),
                empty_slot,
                "tombstoned slot onto {to}"
            );
        }
    }
    assert_eq!(
        item_slots(&pool, parent).await,
        slots_before,
        "no slot moved"
    );
    assert_eq!(count_move_audits(&pool).await, 0, "no move audited");

    // occupancy is not masked: a listed slot onto the hidden child's key
    assert_eq!(
        refusal_wire(&move_slot(&editor, "b0", "a0").await),
        json!({"code": -32602, "message": "cell_item position taken",
               "data": {"reason": "cell_item_position_taken"}})
    );

    // a caller who can view the child moves it, and a global admin
    let moved = assert_rpc_ok(move_slot(&hider, "a0", "m0").await);
    assert_eq!(moved["item"]["item_id"], json!(hidden));
    assert_eq!(moved["item"]["position"], json!("m0"));
    let moved = assert_rpc_ok(move_slot(&admin, "m0", "a0").await);
    assert_eq!(moved["item"]["item_id"], json!(hidden));
    assert_eq!(count_move_audits(&pool).await, 2);

    // deletes reach a hidden edge: occupancy, never the child
    let deleted = assert_rpc_ok(
        run(
            &options,
            "cell_item_remove",
            json!({"list_id": parent, "position": "a0"}),
            &editor,
        )
        .await,
    );
    assert_eq!(deleted, json!({"ok": true, "removed": true, "revision": 3}));
    let deleted = assert_rpc_ok(
        run(
            &options,
            "cell_field_remove",
            json!({"source_id": parent, "name": "link"}),
            &editor,
        )
        .await,
    );
    assert_eq!(deleted, json!({"ok": true, "removed": true, "revision": 4}));
}

/// Insert one `cell_item` row by SQL.
async fn insert_item(pool: &Pool, parent: Uuid, position: &str, child: Uuid) {
    execute_sql(
        pool,
        "INSERT INTO cell_item (list_id, position, item_id) VALUES ($1, $2, $3)",
        &[&parent, &position, &child],
    )
    .await;
}

/// Every page of a relation find under `params`, following `next_cursor`,
/// each item read by `key`.
async fn relation_pages(
    options: &PerformActionOptions,
    method: &str,
    params: &Value,
    account: &AccountRow,
    key: impl Fn(&Value) -> String,
) -> (Vec<Vec<String>>, Vec<String>) {
    let mut pages = Vec::new();
    let mut cursors = Vec::new();
    let mut cursor = Value::Null;
    loop {
        let mut page_params = params.clone();
        page_params["cursor"] = cursor;
        let page = assert_rpc_ok(run(options, method, page_params, account).await);
        pages.push(page["rows"].as_array().unwrap().iter().map(&key).collect());
        cursor = page["next_cursor"].clone();
        match cursor.as_str() {
            None => return (pages, cursors),
            Some(c) => cursors.push(c.to_owned()),
        }
        assert!(pages.len() <= 50, "paging never ends");
    }
}

/// The relation finds page by cursor, the twin's
/// `cell_relation_find.paging.db.test.ts` cases: forward in bytewise key order
/// (mixed-case positions, underscored names) on every engine, reverse oldest
/// first through a `created_at` tie, hidden far ends neither found nor
/// crowding a page, `with_cells` each far end once by the caller's level, and
/// a cursor of the other direction `cursor_invalid`.
#[tokio::test]
async fn relation_finds_page_by_cursor() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (reader, _) = seed(&pool, "reader").await;
    let parent = seed_cell(&pool, "list", CellVisibility::Public, owner_actor).await;
    let child = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let hidden = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    for position in ["a0", "Zz", "a", "B", "Z"] {
        insert_item(&pool, parent, position, child).await;
    }
    for position in ["0a", "0b"] {
        insert_item(&pool, parent, position, hidden).await;
    }
    let position = |i: &Value| i["position"].as_str().unwrap().to_owned();
    let params = json!({"list_id": parent, "limit": 2});
    let (pages, cursors) =
        relation_pages(&options, "cell_item_find", &params, &reader, position).await;
    assert_eq!(pages, [vec!["B", "Z"], vec!["Zz", "a"], vec!["a0"]]);
    assert_eq!(cursors, ["v1.item_pa.Z", "v1.item_pa.a"]);
    let (pages, _) = relation_pages(&options, "cell_item_find", &params, &owner, position).await;
    assert_eq!(pages.concat(), ["0a", "0b", "B", "Z", "Zz", "a", "a0"]);
    // `cell_get`'s bundle reads the same order
    let got = assert_rpc_ok(run(&options, "cell_get", json!({"id": parent}), &reader).await);
    let bundled: Vec<String> = got["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(position)
        .collect();
    assert_eq!(bundled, ["B", "Z", "Zz", "a", "a0"]);

    // reverse: three lists, two items each, at one instant
    let mut parents = Vec::new();
    for _ in 0..3 {
        let p = seed_cell(&pool, "list", CellVisibility::Public, owner_actor).await;
        for position in ["a", "B"] {
            insert_item(&pool, p, position, child).await;
        }
        parents.push(p);
    }
    let hidden_parent = seed_cell(&pool, "list", CellVisibility::Private, owner_actor).await;
    insert_item(&pool, hidden_parent, "a0", child).await;
    execute_sql(
        &pool,
        "UPDATE cell_item SET created_at = '2026-01-01T00:00:00Z' WHERE item_id = $1",
        &[&child],
    )
    .await;
    // `parent` itself holds `child` too, at the same instant
    parents.push(parent);
    parents.sort_unstable();
    let mut expected = Vec::new();
    for p in &parents {
        let positions: &[&str] = if *p == parent {
            &["B", "Z", "Zz", "a", "a0"]
        } else {
            &["B", "a"]
        };
        for position in positions {
            expected.push(format!("{p}/{position}"));
        }
    }
    let edge = |i: &Value| {
        format!(
            "{}/{}",
            i["list_id"].as_str().unwrap(),
            i["position"].as_str().unwrap()
        )
    };
    let params = json!({"item_id": child, "limit": 3});
    let (pages, cursors) = relation_pages(&options, "cell_item_find", &params, &reader, edge).await;
    assert_eq!(pages.concat(), expected);
    assert!(
        pages.iter().rev().skip(1).all(|p| p.len() == 3),
        "full pages"
    );
    assert!(cursors[0].starts_with("v1.item_ca.1767225600000000."));

    // a cursor of the other direction
    let refused = run(
        &options,
        "cell_item_find",
        json!({"item_id": child, "cursor": "v1.item_pa.a0"}),
        &reader,
    )
    .await;
    assert_eq!(refusal(&refused), (400, "cursor_invalid".to_owned()));

    // with_cells: each far end once, at the caller's level
    let with_cells = assert_rpc_ok(
        run(
            &options,
            "cell_item_find",
            json!({"list_id": parent, "with_cells": true}),
            &owner,
        )
        .await,
    );
    let cell_ids: Vec<&str> = with_cells["cells"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(cell_ids, [hidden.to_string(), child.to_string()]);
    assert_eq!(with_cells["cells"][0]["grant_count"], json!(0));
    let as_reader = assert_rpc_ok(
        run(
            &options,
            "cell_item_find",
            json!({"list_id": parent, "with_cells": true}),
            &reader,
        )
        .await,
    );
    assert_eq!(as_reader["cells"].as_array().unwrap().len(), 1);
    assert_eq!(as_reader["cells"][0]["grant_count"], Value::Null);
    let plain = assert_rpc_ok(
        run(
            &options,
            "cell_item_find",
            json!({"list_id": parent}),
            &reader,
        )
        .await,
    );
    assert!(plain.get("cells").is_none());

    // fields, forward: bytewise names
    let client = pool.get().await.unwrap();
    for name in ["b", "aa", "a_b", "a", "a9"] {
        query_cell_field_set(&client, parent, name, child)
            .await
            .unwrap();
    }
    let name = |f: &Value| f["name"].as_str().unwrap().to_owned();
    let (pages, cursors) = relation_pages(
        &options,
        "cell_field_find",
        &json!({"source_id": parent, "limit": 2}),
        &reader,
        name,
    )
    .await;
    assert_eq!(pages.concat(), ["a", "a9", "a_b", "aa", "b"]);
    assert_eq!(cursors, ["v1.field_na.a9", "v1.field_na.aa"]);
    // fields, reverse: the hidden source holds no slot
    query_cell_field_set(&client, hidden_parent, "link", child)
        .await
        .unwrap();
    let source = |f: &Value| f["source_id"].as_str().unwrap().to_owned();
    let (pages, _) = relation_pages(
        &options,
        "cell_field_find",
        &json!({"target_id": child, "limit": 5}),
        &reader,
        source,
    )
    .await;
    assert_eq!(pages, [vec![parent.to_string(); 5]]);
}

/// `cell_grant_find` pages a cell's grants oldest first by cursor, a tie on
/// `created_at` broken by id and a grant added between fetches read after the
/// cursor — the twin's `cell_relation_find.paging.db.test.ts` case.
#[tokio::test]
async fn cell_grant_find_pages_by_cursor() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let mut grantees = Vec::new();
    for i in 0..5 {
        let (_, actor) = seed(&pool, &format!("grantee{i}")).await;
        assert_rpc_ok(
            run(
                &options,
                "cell_grant_create",
                json!({"cell_id": cell, "level": "viewer", "principal": {"kind": "actor", "actor_id": actor}}),
                &owner,
            )
            .await,
        );
        grantees.push(actor);
    }
    execute_sql(
        &pool,
        "UPDATE cell_grant SET created_at = '2026-01-01T00:00:00Z' \
         WHERE actor_id = ANY($1::uuid[])",
        &[&grantees[..3].to_vec()],
    )
    .await;
    let actor = |g: &Value| g["actor_id"].as_str().unwrap().to_owned();
    let (pages, cursors) = relation_pages(
        &options,
        "cell_grant_find",
        &json!({"cell_id": cell, "limit": 2}),
        &owner,
        actor,
    )
    .await;
    assert_eq!(pages.len(), 3);
    assert!(cursors.iter().all(|c| c.starts_with("v1.grant_ca.")));
    let got = pages.concat();
    let mut tied: Vec<String> = grantees[..3].iter().map(Uuid::to_string).collect();
    tied.sort_unstable();
    let mut sorted_head = got[..3].to_vec();
    sorted_head.sort_unstable();
    assert_eq!(sorted_head, tied);
    // ascending grant id inside the tie
    let (id_pages, _) = relation_pages(
        &options,
        "cell_grant_find",
        &json!({"cell_id": cell, "limit": 2}),
        &owner,
        |g: &Value| g["id"].as_str().unwrap().to_owned(),
    )
    .await;
    let head = id_pages.concat()[..3].to_vec();
    let mut sorted = head.clone();
    sorted.sort_unstable();
    assert_eq!(head, sorted);
    assert_eq!(got[3..], [grantees[3].to_string(), grantees[4].to_string()]);

    let first = assert_rpc_ok(
        run(
            &options,
            "cell_grant_find",
            json!({"cell_id": cell, "limit": 4}),
            &owner,
        )
        .await,
    );
    let (_, late) = seed(&pool, "late").await;
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": cell, "level": "viewer", "principal": {"kind": "actor", "actor_id": late}}),
            &owner,
        )
        .await,
    );
    let rest = assert_rpc_ok(
        run(
            &options,
            "cell_grant_find",
            json!({"cell_id": cell, "limit": 4, "cursor": first["next_cursor"]}),
            &owner,
        )
        .await,
    );
    let rest: Vec<String> = rest["rows"].as_array().unwrap().iter().map(actor).collect();
    assert_eq!(rest, [grantees[4].to_string(), late.to_string()]);
    let refused = run(
        &options,
        "cell_grant_find",
        json!({"cell_id": cell, "cursor": "v1.cell_cd.1.00000000-0000-0000-0000-000000000000"}),
        &owner,
    )
    .await;
    assert_eq!(refusal(&refused), (400, "cursor_invalid".to_owned()));
}
