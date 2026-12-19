//! Dispatcher-driven authz tests for the cell verbs — the admin bypass and the
//! creation gate on `cell_clone`, run through [`fuz_actions::perform_action`]
//! so the transaction wrap (a refused deep clone leaves nothing behind) is in
//! the path.
//!
//! - **The admin bypass is the global grant.** A scoped `admin` row (legacy
//!   data — builtin roles are global-only, so no grant path mints one) gets
//!   none of admin's reach: `cell_get` 404-masks a private cell, `cell_list`
//!   leaves it out, and a `path` write is `cell_path_admin_only`.
//! - **`cell_list` refuses an out-of-range page.** A `limit` below 1 or past
//!   `CELL_LIST_LIMIT_MAX`, or an `offset` outside `0..=SAFE_INTEGER_MAX`, is
//!   `invalid_params` with no reason, as on the TS twin — never clamped; a page
//!   in bounds honors both.
//! - **`cell_audit_list` pages by keyset.** `limit` defaults to
//!   `CELL_AUDIT_LIST_LIMIT_DEFAULT` and admits `1..=CELL_AUDIT_LIST_LIMIT_MAX`;
//!   the last event's `seq` as the next `seq_before` reaches the rows a full
//!   first page holds back. Out-of-range input is `invalid_params` with no
//!   reason ahead of the manage gate's 404.
//! - **Write data is `CellData`.** A non-object `data` / `with_data_patch`, or
//!   a non-string `label` / `summary`, is `invalid_params` with no reason on
//!   `cell_create`, `cell_update` and `cell_clone`, ahead of the 404 mask on a
//!   missing or hidden cell, as on the TS twin.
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
//! - **Review gates the grant arms past reads.** An editor grant minted
//!   while a contribution was admitted admits no write once it is rejected —
//!   `cell_update`, `cell_field_set`, and `cell_item_insert` answer the
//!   read's 404 — while the author keeps the owner arm; a holder
//!   leaving a rejected cell hears `still_admitted: false` despite a remaining
//!   role grant.
//! - **A grant needs an admitted cell.** `cell_grant_create` on a cell whose
//!   `review_state` doesn't admit an audience (pending, rejected) is
//!   `403 cell_grant_unadmitted` for the owner and a global admin alike, actor-
//!   and role-shaped, after the manage gate (a non-manager keeps the 404).
//! - **The steward arm.** A non-admin root owner reads a pending contribution
//!   under their root through `cell_get` (with `can_edit` / `can_grant`
//!   false) and the `cell_list` queue, and reviews it; the author still
//!   hears `cell_review_forbidden`, a stranger the 404. The arm stops at
//!   those surfaces: `cell_clone` of the contribution and a create under it
//!   are the 404 a stranger gets.
//! - **`cell_review` transitions carry their from-state.** Admission moves
//!   only a pending contribution, rejection a pending or admitted one (the
//!   takedown); any other transition is `400 cell_not_pending` and leaves the
//!   cell as it was. No decision touches visibility; each answers the
//!   `decision` it recorded.
//! - **The steward is the governing root's manager.** A nested pending
//!   comment under another author's admitted post is read and reviewed by
//!   the root's owner, not the post's author. An author-narrowed admitted
//!   contribution isn't stewarded for reads, yet its root owner's review
//!   authority takes it down; an author's self-flip to public is inert,
//!   and the arm closes on `cell_get`, `cell_list`, and `cell_review` once
//!   the root is tombstoned.
//! - **A new fact ref needs possession.** A non-admin `cell_create`,
//!   `cell_update`, or `cell_clone` whose `data` introduces a ref its acting
//!   actor holds no `fact_holder` row for is `403 cell_ref_not_held`, the same
//!   answer for a stored and an unstored hash; putting identical bytes makes
//!   an actor a holder; refs a cell already carries (an update) or its source
//!   carries (each row of a clone, shallow or deep) stay admitted; a global
//!   admin is not gated; a hash inside prose is not a ref; and a database
//!   without the fact chain refuses a new ref the same way.
//! - **A root's policy is the manager's, and opaque.** A non-null policy write
//!   — at a root's `cell_create` or through `cell_policy_set` — is
//!   `cell_policy_unsupported` with no authorizer mounted or one keeping the
//!   default `validate_policy`, and the mounted one's refusal otherwise;
//!   clearing needs no authorizer. `cell_policy_set` 404-masks a caller who
//!   doesn't manage the root, an editor-grant holder as a stranger, and
//!   answers `cell_policy_root_only` on a contribution (as `cell_create` does for a
//!   policy beside a `parent_id`); the authorizer reads the column, so an
//!   editor rewriting the root's `data.policy` changes nothing, and each set is
//!   audited with the new and the previous policy. A clone is born without one.
//! - **The grant authorizer sees only managers.** A mounted
//!   `CellGrantCreateAuthorize` runs after the manage, review and role
//!   gates — a non-manager's 404 and an unknown role's 400 never reach it — for
//!   a new grant and a level change alike; its refusal is
//!   `403 cell_grant_not_authorized` with no grant row and no audit row.
//! - **A grant names a live actor.** An actor-shaped `cell_grant_create` to a
//!   missing actor, a tombstoned one, or one of a soft-deleted account is one
//!   body — `404` `actor not found`, no `data` — after the manage mask (a
//!   non-manager's answer is the same for a live and a missing actor) and
//!   before the grant hook and the owner check (a dead owner's actor is the
//!   actor's 404), with no grant and no audit row; a grant across an
//!   uncommitted delete of its grantee's account waits, then is refused.
//! - **A move reaches only listed slots.** `cell_item_move` of a slot whose
//!   child the caller can't view, or whose child is soft-deleted, is the
//!   empty slot's body — onto a free key and an occupied one alike — with no
//!   move and no audit row; a viewer of the child and a global admin move it.
//!   Occupancy is not masked: `position_taken` onto a hidden child's key, and
//!   `deleted: true` for an item or field delete of a hidden edge.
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
use fuz_auth::{
    AUTH_MIGRATIONS, AccountRow, CredentialType, ROLE_ADMIN, RequestActorContext, RoleRegistry,
    RoleSpec,
};
use fuz_cell::cell_field_queries::query_cell_field_set;
use fuz_cell::cell_item_queries::query_cell_item_insert;
use fuz_cell::cell_queries::{CELL_LIST_LIMIT_MAX, query_cell_create, query_cell_delete};
use fuz_cell::{
    CELL_AUDIT_LIST_LIMIT_DEFAULT, CELL_AUDIT_LIST_LIMIT_MAX, CELL_MIGRATIONS, CellVisibility,
};
use fuz_cell_actions::{
    CELL_CLONE_DATA_BYTES_MAX, CELL_RELATIONS_BUNDLE_LIMIT, CellContributionAuthorize,
    CellContributionAuthorizeInput, CellContributionVerdict, CellDataValidator,
    CellGrantCreateAuthorize, CellGrantCreateAuthorizeInput, CellGrantRevokeAuthorize,
    CellGrantRevokeAuthorizeInput, CellSpecSetOptions, ERROR_CELL_POLICY_INVALID,
    build_cell_spec_set,
};
use fuz_db::{ActionDb, Pool};
use fuz_fact::{FACT_MIGRATIONS, FactStore, PgFactStore, PutOptions, query_orphan_facts_delete};
use fuz_http::JsonrpcError;
use fuz_testing::{
    TestEngine, TestingDbOptions, assert_rpc_ok, dispatch_options, grant_role, grant_scoped_role,
    perform_as, race, rpc_refusal, seed_account_actor, seed_extra_actor,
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

impl CellContributionAuthorize for SpaceRootsAdminOnly {
    fn authorize<'a>(
        &'a self,
        auth: &'a RequestActorContext,
        input: &'a CellContributionAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellContributionVerdict, JsonrpcError>> {
        let deny = input.root_id.is_none()
            && input.kind.as_deref() == Some("space")
            && !auth.has_scoped_role(ROLE_ADMIN, None);
        Box::pin(async move {
            Ok(if deny {
                CellContributionVerdict::Deny
            } else {
                CellContributionVerdict::Allow {
                    review_required: false,
                }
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

impl CellContributionAuthorize for CountingAllow {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        _input: &'a CellContributionAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellContributionVerdict, JsonrpcError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(CellContributionVerdict::Allow {
                review_required: false,
            })
        })
    }
}

fn options(pool: &Pool) -> PerformActionOptions {
    options_with(pool, Some(Arc::new(SpaceRootsAdminOnly)))
}

fn options_with(
    pool: &Pool,
    authorizer: Option<Arc<dyn CellContributionAuthorize>>,
) -> PerformActionOptions {
    options_full(pool, authorizer, None)
}

fn options_full(
    pool: &Pool,
    authorize_contribution: Option<Arc<dyn CellContributionAuthorize>>,
    grant_create_authorizer: Option<Arc<dyn CellGrantCreateAuthorize>>,
) -> PerformActionOptions {
    options_all(pool, authorize_contribution, grant_create_authorizer, None)
}

fn options_all(
    pool: &Pool,
    authorize_contribution: Option<Arc<dyn CellContributionAuthorize>>,
    grant_create_authorizer: Option<Arc<dyn CellGrantCreateAuthorize>>,
    grant_revoke_authorizer: Option<Arc<dyn CellGrantRevokeAuthorize>>,
) -> PerformActionOptions {
    options_from(
        pool,
        CellSpecSetOptions {
            roles: test_roles(),
            validator: None,
            authorize_contribution,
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
        &json!({"label": kind}),
        Some(kind),
        Some(visibility),
        None,
        None,
        None,
        None,
        None,
        Some(created_by),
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
) -> Result<fuz_actions::ActionOutput, JsonrpcError> {
    perform_as(options, method, params, account.id, CredentialType::Session).await
}

/// The `(status, data.reason)` of a refused call.
#[track_caller]
fn refusal(result: &Result<fuz_actions::ActionOutput, JsonrpcError>) -> (u16, String) {
    let (status, reason) = rpc_refusal(result);
    (status.as_u16(), reason.unwrap_or("").to_owned())
}

async fn count_cells(pool: &Pool) -> i64 {
    pool.get()
        .await
        .unwrap()
        .query_one("SELECT count(*) FROM cell", &[])
        .await
        .unwrap()
        .get(0)
}

/// `cell_list` refuses an out-of-range page — `limit` below 1 or past
/// `CELL_LIST_LIMIT_MAX`, an `offset` outside `0..=SAFE_INTEGER_MAX` — rather
/// than clamping it, as the TS twin's schema does: 400 `invalid_params` with
/// the generic message and no `data` — and so are the enum-valued filters'
/// other values (`shared_with`, `order_by`, `order_direction`). A page inside the bounds is served,
/// `limit` and `offset` honored.
#[tokio::test]
async fn cell_list_refuses_an_out_of_range_page() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await);
    }

    for params in [
        json!({"limit": 0}),
        json!({"limit": CELL_LIST_LIMIT_MAX + 1}),
        json!({"limit": -1}),
        json!({"offset": -1}),
        json!({"offset": fuz_http::SAFE_INTEGER_MAX + 1}),
        json!({"shared_with": "bogus"}),
        json!({"order_by": "bogus"}),
        json!({"order_direction": "bogus"}),
    ] {
        match run(&options, "cell_list", params.clone(), &owner).await {
            Err(error) => {
                let status = fuz_http::error_code_to_http_status(error.code);
                assert_eq!(status.as_u16(), 400, "{params}");
                assert_eq!(
                    error.code,
                    fuz_http::JsonrpcErrorCode::InvalidParams,
                    "{params}"
                );
                assert_eq!(error.message, fuz_http::INVALID_PARAMS_MESSAGE, "{params}");
                assert!(error.data.is_none(), "{params}: {error:?}");
            }
            Ok(_) => panic!("{params}: an out-of-range page was served"),
        }
    }

    let at_max = assert_rpc_ok(
        run(
            &options,
            "cell_list",
            json!({"limit": CELL_LIST_LIMIT_MAX}),
            &owner,
        )
        .await,
    );
    assert_eq!(at_max["cells"].as_array().unwrap().len(), 3);
    let paged = assert_rpc_ok(
        run(
            &options,
            "cell_list",
            json!({"limit": 1, "offset": 1, "order_direction": "asc"}),
            &owner,
        )
        .await,
    );
    let paged = paged["cells"].as_array().unwrap();
    assert_eq!(paged.len(), 1);
    assert_eq!(paged[0]["id"], json!(ids[1]));
}

/// Insert `count` audit rows naming `cell` under `cell_id`, the key every
/// cell mutation's envelope carries.
async fn insert_cell_audit_rows(pool: &Pool, actor: Uuid, cell: Uuid, count: usize) {
    let client = pool.get().await.unwrap();
    let metadata = json!({ "cell_id": cell }).to_string();
    for _ in 0..count {
        client
            .execute(
                "INSERT INTO audit_log (event_type, outcome, actor_id, metadata)
                 VALUES ('cell_field_set', 'success', $1, $2::text::jsonb)",
                &[&actor, &metadata],
            )
            .await
            .unwrap();
    }
}

/// The `seq`s of a `cell_audit_list` page, in wire order.
#[track_caller]
fn audit_seqs(output: &Value) -> Vec<i64> {
    output["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect()
}

/// `cell_audit_list` pages by keyset: `limit` defaults to
/// `CELL_AUDIT_LIST_LIMIT_DEFAULT` and admits `1..=CELL_AUDIT_LIST_LIMIT_MAX`,
/// and passing the last `seq` as `seq_before` walks the whole timeline, so a
/// flood of newer rows can't bury older ones. Out of bounds — a `limit` of 0
/// or past the max, a `seq_before` below 1, a fraction, an explicit `null`,
/// an unknown key — is 400 `invalid_params` with the generic message and no
/// `data`, as the TS twin's schema answers, ahead of the manage gate's 404.
#[tokio::test]
async fn cell_audit_list_pages_and_refuses_out_of_range_input() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let cell = seed_cell(&pool, "note", CellVisibility::Private, owner_actor).await;
    let total = usize::try_from(CELL_AUDIT_LIST_LIMIT_MAX).unwrap() + 5;
    insert_cell_audit_rows(&pool, owner_actor, cell, total).await;

    for params in [
        json!({"cell_id": cell, "limit": 0}),
        json!({"cell_id": cell, "limit": CELL_AUDIT_LIST_LIMIT_MAX + 1}),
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
        for caller in [&owner, &stranger] {
            match run(&options, "cell_audit_list", params.clone(), caller).await {
                Err(error) => {
                    assert_eq!(
                        error.code,
                        fuz_http::JsonrpcErrorCode::InvalidParams,
                        "{params}"
                    );
                    assert_eq!(error.message, fuz_http::INVALID_PARAMS_MESSAGE, "{params}");
                    assert!(error.data.is_none(), "{params}: {error:?}");
                }
                Ok(_) => panic!("{params}: out-of-range input was served"),
            }
        }
    }

    // a stranger in bounds still gets the manage gate's 404 mask
    assert_eq!(
        refusal(
            &run(
                &options,
                "cell_audit_list",
                json!({"cell_id": cell}),
                &stranger
            )
            .await
        ),
        (404, "cell_not_found".to_owned())
    );

    let default_page = assert_rpc_ok(
        run(
            &options,
            "cell_audit_list",
            json!({"cell_id": cell}),
            &owner,
        )
        .await,
    );
    let default_seqs = audit_seqs(&default_page);
    assert_eq!(
        default_seqs.len(),
        usize::try_from(CELL_AUDIT_LIST_LIMIT_DEFAULT).unwrap()
    );
    assert!(default_seqs.windows(2).all(|w| w[0] > w[1]), "newest first");
    let one = assert_rpc_ok(
        run(
            &options,
            "cell_audit_list",
            json!({"cell_id": cell, "limit": 1}),
            &owner,
        )
        .await,
    );
    assert_eq!(audit_seqs(&one), default_seqs[..1]);
    let at_max = assert_rpc_ok(
        run(
            &options,
            "cell_audit_list",
            json!({"cell_id": cell, "limit": CELL_AUDIT_LIST_LIMIT_MAX}),
            &owner,
        )
        .await,
    );
    let at_max = audit_seqs(&at_max);
    assert_eq!(
        at_max.len(),
        usize::try_from(CELL_AUDIT_LIST_LIMIT_MAX).unwrap()
    );

    // the cursor reaches the rows under the first full page, then runs out
    let rest = assert_rpc_ok(
        run(
            &options,
            "cell_audit_list",
            json!({"cell_id": cell, "seq_before": at_max.last().unwrap(), "limit": 200}),
            &owner,
        )
        .await,
    );
    let rest = audit_seqs(&rest);
    assert_eq!(rest.len(), 5);
    assert!(rest[0] < *at_max.last().unwrap(), "the cursor is exclusive");
    let past_oldest = assert_rpc_ok(
        run(
            &options,
            "cell_audit_list",
            json!({"cell_id": cell, "seq_before": rest.last().unwrap()}),
            &owner,
        )
        .await,
    );
    assert!(audit_seqs(&past_oldest).is_empty());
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
    let assert_invalid_params = |result: Result<fuz_actions::ActionOutput, JsonrpcError>,
                                 label: &str| match result {
        Err(error) => {
            let status = fuz_http::error_code_to_http_status(error.code);
            assert_eq!(status.as_u16(), 400, "{label}");
            assert_eq!(
                error.code,
                fuz_http::JsonrpcErrorCode::InvalidParams,
                "{label}"
            );
            assert_eq!(error.message, fuz_http::INVALID_PARAMS_MESSAGE, "{label}");
            assert!(error.data.is_none(), "{label}: {error:?}");
        }
        Ok(_) => panic!("{label}: mistyped data was admitted"),
    };
    let before = count_cells(&pool).await;
    for data in bad_data {
        assert_invalid_params(
            run(&options, "cell_create", json!({"data": data}), &owner).await,
            &format!("cell_create data {data}"),
        );
        for (cell_id, as_who) in [(missing, &owner), (hidden, &stranger)] {
            assert_invalid_params(
                run(
                    &options,
                    "cell_update",
                    json!({"cell_id": cell_id, "data": data}),
                    as_who,
                )
                .await,
                &format!("cell_update {cell_id} data {data}"),
            );
            assert_invalid_params(
                run(
                    &options,
                    "cell_clone",
                    json!({"source_id": cell_id, "with_data_patch": data}),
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

    // cell_list: the admin visibility branch is global-only.
    let listed = |value: &Value| {
        value["cells"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == json!(private))
    };
    let scoped_list = assert_rpc_ok(run(&options, "cell_list", json!({}), &scoped_admin).await);
    assert!(!listed(&scoped_list), "a scoped admin doesn't list it");
    let global_list = assert_rpc_ok(run(&options, "cell_list", json!({}), &global_admin).await);
    assert!(listed(&global_list), "the global admin does");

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
    let denied = run(&options, "cell_clone", json!({"source_id": space}), &member).await;
    assert_eq!(refusal(&denied), (403, "cell_create_forbidden".to_owned()));
    // A deep clone gates every cell it writes: the `space` child is refused and
    // the transaction takes the already-written root with it.
    let deep = run(
        &options,
        "cell_clone",
        json!({"source_id": note, "deep": true}),
        &member,
    )
    .await;
    assert_eq!(refusal(&deep), (403, "cell_create_forbidden".to_owned()));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");

    // What the policy admits still clones: a shallow note clone (the child is
    // an edge, not a new cell), and the admin's space clone.
    let shallow =
        assert_rpc_ok(run(&options, "cell_clone", json!({"source_id": note}), &member).await);
    assert_ne!(shallow["cell"]["id"], json!(note));
    assert_rpc_ok(run(&options, "cell_clone", json!({"source_id": space}), &admin).await);
}

/// Put `child` at `count` positions under `parent`, past the RPC budget.
async fn seed_items(pool: &Pool, parent: Uuid, child: Uuid, prefix: &str, count: i32) {
    pool.get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO cell_item (parent_id, position, child_id)
             SELECT $1, $2::text || lpad(n::text, 6, '0') || '1', $3
             FROM generate_series(1, $4::int) AS n",
            &[&parent, &prefix, &child, &count],
        )
        .await
        .expect("seed items");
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
            json!({"source_id": source, "deep": deep}),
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
        json!({"source_id": wide, "with_data_patch": {"kind": "x"}}),
        &owner,
    )
    .await;
    assert_eq!(refusal(&both), (400, "cell_kind_in_data".to_owned()));
    assert_eq!(count_cells(&pool).await, before, "nothing was written");

    let fielded = seed_cell(&pool, "note", CellVisibility::Public, owner_actor).await;
    let seed_fields = async |prefix: &str, count: i32| {
        pool.get()
            .await
            .unwrap()
            .execute(
                "INSERT INTO cell_field (source_id, name, target_id)
                 SELECT $1, $2::text || n::text, $3 FROM generate_series(1, $4::int) AS n",
                &[&fielded, &prefix, &child, &count],
            )
            .await
            .expect("seed fields");
    };
    seed_fields("a", limit).await;
    assert_rpc_ok(clone(fielded, false, &owner).await);
    seed_fields("b", 1).await;
    let (status, reason) = refusal(&clone(fielded, false, &owner).await);
    assert_eq!((status, reason.as_str()), TOO_LARGE);

    // Bytes: a child past half the bound clones once and not twice. It is
    // private, so a caller who can't view it weighs nothing. Many short
    // strings, since pglet's `idx_cell_data` can't hold one long one.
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
        json!({"source_id": source, "deep": true, "with_data_patch": patch("more")}),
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
            json!({"source_id": child, "with_data_patch": patch("one")}),
            &owner,
        )
        .await,
    );
    let grown_again = run(
        &options,
        "cell_clone",
        json!({"source_id": grown["cell"]["id"], "with_data_patch": patch("two")}),
        &owner,
    )
    .await;
    let (status, reason) = refusal(&grown_again);
    assert_eq!((status, reason.as_str()), TOO_LARGE);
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
    let mounted: Arc<dyn CellContributionAuthorize> = Arc::<CountingAllow>::clone(&authorizer);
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

impl CellContributionAuthorize for RecordingAllow {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        input: &'a CellContributionAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellContributionVerdict, JsonrpcError>> {
        self.seen
            .lock()
            .unwrap()
            .push((input.kind.clone(), input.parent_kind.clone()));
        Box::pin(async {
            Ok(CellContributionVerdict::Allow {
                review_required: false,
            })
        })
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
    let mounted: Arc<dyn CellContributionAuthorize> = Arc::<RecordingAllow>::clone(&authorizer);
    let options = options_from(
        &pool,
        CellSpecSetOptions {
            roles: test_roles(),
            validator: Some(validator),
            authorize_contribution: Some(mounted),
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
            json!({"source_id": space_id, "deep": true, "with_data_patch": {"summary": "x"}}),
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

/// Set a cell's `review_state` marker directly.
async fn set_review_state(pool: &Pool, cell_id: Uuid, review_state: Option<&str>) {
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE cell SET review_state = $2::text WHERE id = $1",
            &[&cell_id, &review_state],
        )
        .await
        .expect("set review_state");
}

/// Seed a contribution under `root` with an explicit review marker.
async fn seed_contribution(
    pool: &Pool,
    root: Uuid,
    visibility: CellVisibility,
    review_state: Option<&str>,
    author: Uuid,
) -> Uuid {
    let client = pool.get().await.unwrap();
    query_cell_create(
        &client,
        &json!({"secret": "contribution body"}),
        Some("post"),
        Some(visibility),
        None,
        Some(root),
        Some(root),
        review_state,
        None,
        Some(author),
    )
    .await
    .expect("seed contribution")
    .id
}

/// An editor grant minted while a contribution was admitted stops admitting
/// once the root owner rejects it — on every write verb, since each echoes or
/// reveals the row it touches (`cell_update` returns the full cell).
#[tokio::test]
async fn editor_grant_on_a_rejected_contribution_stops_admitting_writes() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (root_owner, root_owner_actor) = seed(&pool, "root_owner").await;
    let (author, author_actor) = seed(&pool, "author").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let root = seed_cell(&pool, "forum", CellVisibility::Public, root_owner_actor).await;
    let post = seed_contribution(
        &pool,
        root,
        CellVisibility::Public,
        Some("admitted"),
        author_actor,
    )
    .await;
    let other = seed_cell(&pool, "note", CellVisibility::Public, editor_actor).await;
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": post, "level": "editor",
                   "principal": {"kind": "actor", "actor_id": editor_actor}}),
            &author,
        )
        .await,
    );
    // control: the grant admits a write while the post is admitted
    assert_rpc_ok(run(&options, "cell_update", json!({"cell_id": post}), &editor).await);
    // the root owner holds an editor grant too, so after the rejection the
    // steward arm reads the row while the grant arm stays shut
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": post, "level": "editor",
                   "principal": {"kind": "actor", "actor_id": root_owner_actor}}),
            &author,
        )
        .await,
    );
    assert_rpc_ok(
        run(
            &options,
            "cell_review",
            json!({"cell_id": post, "verdict": "reject", "expected_revision": 0}),
            &root_owner,
        )
        .await,
    );
    let masked = (404, "cell_not_found".to_owned());
    let writes = [
        ("cell_get", json!({"id": post})),
        ("cell_update", json!({"cell_id": post})),
        (
            "cell_field_set",
            json!({"source_id": post, "name": "link", "target_id": other}),
        ),
        (
            "cell_item_insert",
            json!({"parent_id": post, "child_id": other, "position": "a0"}),
        ),
    ];
    for (method, params) in writes {
        let result = run(&options, method, params, &editor).await;
        assert_eq!(refusal(&result), masked, "{method}");
    }
    // a steward's pre-rejection editor grant: `cell_get` admits, `can_edit` is false
    let stewarded =
        assert_rpc_ok(run(&options, "cell_get", json!({"id": post}), &root_owner).await);
    assert_eq!(
        stewarded["can_edit"],
        json!(false),
        "steward with an editor grant"
    );
    // the author keeps the owner arm
    assert_rpc_ok(run(&options, "cell_update", json!({"cell_id": post}), &author).await);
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

        // the revoke, holding the cell's row as a write would
        let mut holder_client = pool.get().await.unwrap();
        let holder = holder_client.transaction().await.unwrap();
        holder
            .execute("SELECT 1 FROM cell WHERE id = $1 FOR UPDATE", &[&cell])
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

async fn cell_revision(pool: &Pool, cell: Uuid) -> i64 {
    pool.get()
        .await
        .unwrap()
        .query_one("SELECT revision::int8 FROM cell WHERE id = $1", &[&cell])
        .await
        .unwrap()
        .get(0)
}

/// `cell_grant_revoke`'s `still_admitted` recompute follows `review_state`: a
/// holder leaving a rejected cell is not still admitted by a remaining role
/// grant.
#[tokio::test]
async fn self_revoke_on_a_rejected_cell_is_not_still_admitted() {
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
    set_review_state(&pool, cell, Some("rejected")).await;
    let revoked = assert_rpc_ok(
        run(
            &options,
            "cell_grant_revoke",
            json!({"grant_id": actor_grant["grant"]["id"]}),
            &holder,
        )
        .await,
    );
    assert_eq!(revoked["still_admitted"], json!(false));
}

#[tokio::test]
async fn grant_create_refuses_an_unapproved_cell_after_the_manage_gate() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let (_, target) = seed(&pool, "target").await;
    let post = seed_cell(&pool, "post", CellVisibility::Private, owner_actor).await;
    let actor_shaped = json!({
        "cell_id": post,
        "level": "viewer",
        "principal": {"kind": "actor", "actor_id": target},
    });
    let role_shaped = json!({
        "cell_id": post,
        "level": "viewer",
        "principal": {"kind": "role", "role": ROLE_MEMBER},
    });

    // (an unknown marker is unrepresentable: the `cell_review_state_known` CHECK)
    for review_state in ["pending", "rejected"] {
        set_review_state(&pool, post, Some(review_state)).await;
        for granter in [&owner, &admin] {
            for params in [&actor_shaped, &role_shaped] {
                let refused = run(&options, "cell_grant_create", params.clone(), granter).await;
                assert_eq!(
                    refusal(&refused),
                    (403, "cell_grant_unadmitted".to_owned()),
                    "{review_state} {}",
                    granter.username
                );
            }
        }
        // A non-manager keeps the 404 mask — the refusal comes after it.
        let masked = run(
            &options,
            "cell_grant_create",
            actor_shaped.clone(),
            &stranger,
        )
        .await;
        assert_eq!(
            refusal(&masked),
            (404, "cell_not_found".to_owned()),
            "{review_state}"
        );
    }
    let listed = assert_rpc_ok(
        run(
            &options,
            "cell_grant_list",
            json!({"cell_id": post}),
            &owner,
        )
        .await,
    );
    assert_eq!(listed["grants"], json!([]), "no refused grant wrote a row");

    for review_state in [Some("admitted"), None] {
        set_review_state(&pool, post, review_state).await;
        assert_rpc_ok(run(&options, "cell_grant_create", actor_shaped.clone(), &owner).await);
        assert_rpc_ok(run(&options, "cell_grant_create", role_shaped.clone(), &admin).await);
    }
}

#[tokio::test]
async fn the_root_owner_stewards_a_pending_contribution() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (root_owner, root_owner_actor) = seed(&pool, "root_owner").await;
    let (author, author_actor) = seed(&pool, "author").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let root = seed_cell(&pool, "forum", CellVisibility::Public, root_owner_actor).await;
    let post = {
        let client = pool.get().await.unwrap();
        query_cell_create(
            &client,
            &json!({}),
            Some("post"),
            Some(CellVisibility::Private),
            None,
            Some(root),
            Some(root),
            Some("pending"),
            None,
            Some(author_actor),
        )
        .await
        .expect("seed pending post")
        .id
    };

    // cell_get: the steward reads it, with the base predicates' flags.
    let got = assert_rpc_ok(run(&options, "cell_get", json!({"id": post}), &root_owner).await);
    assert_eq!(got["cell"]["id"], json!(post));
    assert_eq!(got["can_edit"], json!(false), "a steward does not edit");
    assert_eq!(got["can_grant"], json!(false), "a steward does not manage");
    let masked = run(&options, "cell_get", json!({"id": post}), &stranger).await;
    assert_eq!(refusal(&masked), (404, "cell_not_found".to_owned()));

    // cell_list: the queue under the steward's root.
    let queue = assert_rpc_ok(
        run(
            &options,
            "cell_list",
            json!({"root_id": root, "review_state": "pending"}),
            &root_owner,
        )
        .await,
    );
    let ids: Vec<&Value> = queue["cells"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| &c["id"])
        .collect();
    assert_eq!(ids, vec![&json!(post)], "the steward reads the queue");

    // The arm stops at the reviewer's surfaces: a clone and a contribution
    // under the pending post are the stranger's 404.
    let clone = run(
        &options,
        "cell_clone",
        json!({"source_id": post}),
        &root_owner,
    )
    .await;
    assert_eq!(refusal(&clone), (404, "cell_not_found".to_owned()), "clone");
    let under = run(
        &options,
        "cell_create",
        json!({"kind": "comment", "data": {}, "parent_id": post}),
        &root_owner,
    )
    .await;
    assert_eq!(
        refusal(&under),
        (404, "cell_not_found".to_owned()),
        "create under"
    );

    // cell_review: the author is refused at the root check, a stranger is
    // masked, the steward reaches the root check and passes it.
    let review = |account| {
        run(
            &options,
            "cell_review",
            json!({"cell_id": post, "verdict": "admit", "expected_revision": 0}),
            account,
        )
    };
    assert_eq!(
        refusal(&review(&author).await),
        (403, "cell_review_forbidden".to_owned())
    );
    assert_eq!(
        refusal(&review(&stranger).await),
        (404, "cell_not_found".to_owned())
    );
    // admitted, the private post leaves the steward arm (pending or rejected
    // only), so the answer omits the cell the steward no longer reads
    let admitted = assert_rpc_ok(review(&root_owner).await);
    assert_eq!(
        admitted,
        json!({}),
        "the answer holds no cell the steward no longer reads"
    );
    let after = run(&options, "cell_get", json!({"id": post}), &root_owner).await;
    assert_eq!(refusal(&after), (404, "cell_not_found".to_owned()));
}

fn status_of(result: &Result<fuz_actions::ActionOutput, JsonrpcError>) -> u16 {
    match result {
        Err(error) => {
            let status = fuz_http::error_code_to_http_status(error.code);
            status.as_u16()
        }
        Ok(_) => 200,
    }
}

/// The steward arm keys on the governing root, not the parent: the root
/// owner reads a nested pending comment under another author's post, and
/// the post's author does not.
#[tokio::test]
async fn steward_arm_reaches_a_nested_contribution_through_the_root() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (root_owner, root_owner_actor) = seed(&pool, "root_owner").await;
    let (post_author, post_author_actor) = seed(&pool, "post_author").await;
    let (_, commenter_actor) = seed(&pool, "commenter").await;
    let root = seed_cell(&pool, "forum", CellVisibility::Public, root_owner_actor).await;
    let post = seed_contribution(
        &pool,
        root,
        CellVisibility::Public,
        Some("admitted"),
        post_author_actor,
    )
    .await;
    let comment = {
        let client = pool.get().await.unwrap();
        query_cell_create(
            &client,
            &json!({}),
            Some("comment"),
            Some(CellVisibility::Private),
            None,
            Some(post),
            Some(root),
            Some("pending"),
            None,
            Some(commenter_actor),
        )
        .await
        .expect("seed nested comment")
        .id
    };
    let got = run(&options, "cell_get", json!({"id": comment}), &root_owner).await;
    assert_eq!(
        status_of(&got),
        200,
        "the root owner stewards the nested comment"
    );
    let by_parent = run(&options, "cell_get", json!({"id": comment}), &post_author).await;
    assert_eq!(
        refusal(&by_parent),
        (404, "cell_not_found".to_owned()),
        "the parent's author is not the steward"
    );
    let reviewed = run(
        &options,
        "cell_review",
        json!({"cell_id": comment, "verdict": "admit", "expected_revision": 0}),
        &root_owner,
    )
    .await;
    assert_eq!(status_of(&reviewed), 200, "the root owner reviews it");
}

/// `cell_review` transitions carry their from-state. A root owner granted a
/// view of a private contribution that was never pending — admitted at birth,
/// as a policy without review stamps it — is refused 400
/// `cell_not_pending` on admission, and the cell is left as it was. An
/// admitted contribution is not admitted again but is taken down by a
/// rejection; a rejected or unmarked one moves neither way. No decision
/// touches visibility.
#[tokio::test]
async fn cell_review_transitions_carry_their_from_state() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (root_owner, root_owner_actor) = seed(&pool, "root_owner").await;
    let (author, author_actor) = seed(&pool, "author").await;
    let root = seed_cell(&pool, "forum", CellVisibility::Public, root_owner_actor).await;
    let not_pending = (400, "cell_not_pending".to_owned());
    let review = |cell: Uuid, verdict: &'static str| {
        let options = &options;
        let root_owner = &root_owner;
        async move {
            run(
                options,
                "cell_review",
                json!({"cell_id": cell, "verdict": verdict, "expected_revision": 0}),
                root_owner,
            )
            .await
        }
    };
    let read_cell = |cell: Uuid| {
        let options = &options;
        let author = &author;
        async move {
            assert_rpc_ok(run(options, "cell_get", json!({"id": cell}), author).await)["cell"]
                .clone()
        }
    };

    // a private admitted contribution its author shares with the root owner,
    // who then "admits" it
    let shared = seed_contribution(
        &pool,
        root,
        CellVisibility::Private,
        Some("admitted"),
        author_actor,
    )
    .await;
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({"cell_id": shared, "level": "viewer",
                   "principal": {"kind": "actor", "actor_id": root_owner_actor}}),
            &author,
        )
        .await,
    );
    assert_eq!(refusal(&review(shared, "admit").await), not_pending);
    let after = read_cell(shared).await;
    assert_eq!(after["visibility"], json!("private"));
    assert_eq!(after["review_state"], json!("admitted"));

    // no marker at all: neither way
    let unmarked = seed_contribution(&pool, root, CellVisibility::Public, None, author_actor).await;
    for decision in ["admit", "reject"] {
        assert_eq!(
            refusal(&review(unmarked, decision).await),
            not_pending,
            "unmarked, {decision}"
        );
    }
    assert_eq!(read_cell(unmarked).await["review_state"], Value::Null);

    // admitted: not admitted again, but taken down; then rejected is final.
    // Public, so the root owner still reads it once admitted (an admitted
    // private contribution leaves the steward arm, as a narrowed one does).
    let pending = seed_contribution(
        &pool,
        root,
        CellVisibility::Public,
        Some("pending"),
        author_actor,
    )
    .await;
    let admitted = assert_rpc_ok(review(pending, "admit").await);
    assert_eq!(
        admitted["cell"]["visibility"],
        json!("public"),
        "admission keeps visibility"
    );
    assert_eq!(
        refusal(&review(pending, "admit").await),
        not_pending,
        "admit twice"
    );
    let taken_down = assert_rpc_ok(review(pending, "reject").await);
    assert_eq!(taken_down["cell"]["review_state"], json!("rejected"));
    assert_eq!(
        taken_down["cell"]["visibility"],
        json!("public"),
        "visibility untouched"
    );
    for decision in ["admit", "reject"] {
        assert_eq!(
            refusal(&review(pending, decision).await),
            not_pending,
            "taken down, {decision}"
        );
    }

    // rejected from pending: final either way
    let rejected = seed_contribution(
        &pool,
        root,
        CellVisibility::Public,
        Some("pending"),
        author_actor,
    )
    .await;
    assert_rpc_ok(review(rejected, "reject").await);
    for decision in ["admit", "reject"] {
        assert_eq!(
            refusal(&review(rejected, decision).await),
            not_pending,
            "rejected, {decision}"
        );
    }
    let after = read_cell(rejected).await;
    assert_eq!(after["review_state"], json!("rejected"));
    assert_eq!(after["visibility"], json!("public"));

    assert_eq!(read_cell(shared).await["visibility"], json!("private"));
}

/// An author-narrowed admitted contribution isn't stewarded; an author's
/// self-flip to public is inert; the steward arm covers the `ids` batch read
/// and closes on every surface once the root is tombstoned. (An unknown
/// marker, which once tabled here, is unrepresentable: the
/// `cell_review_state_known` CHECK refuses it.)
#[tokio::test]
async fn steward_edges_and_tombstoned_root() {
    let pool = DB.open().await;
    let options = options(&pool);
    let (root_owner, root_owner_actor) = seed(&pool, "root_owner").await;
    let (author, author_actor) = seed(&pool, "author").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let root = seed_cell(&pool, "forum", CellVisibility::Public, root_owner_actor).await;
    // The author narrowing an admitted contribution: not stewarded for
    // reads, but the root owner's review authority reaches it — the takedown
    // works, while the author is still refused and a stranger masked.
    let narrowed = seed_contribution(
        &pool,
        root,
        CellVisibility::Private,
        Some("admitted"),
        author_actor,
    )
    .await;
    let read = run(&options, "cell_get", json!({"id": narrowed}), &root_owner).await;
    assert_eq!(status_of(&read), 404, "narrowed admitted is not stewarded");
    let takedown = |account| {
        run(
            &options,
            "cell_review",
            json!({"cell_id": narrowed, "verdict": "reject", "expected_revision": 0}),
            account,
        )
    };
    assert_eq!(
        refusal(&takedown(&author).await),
        (403, "cell_review_forbidden".to_owned())
    );
    assert_eq!(
        refusal(&takedown(&stranger).await),
        (404, "cell_not_found".to_owned())
    );
    let taken_down = assert_rpc_ok(takedown(&root_owner).await);
    assert_eq!(taken_down["cell"]["review_state"], json!("rejected"));
    assert_eq!(taken_down["cell"]["visibility"], json!("private"));
    // The author setting their own pending contribution public is inert.
    let pending = seed_contribution(
        &pool,
        root,
        CellVisibility::Private,
        Some("pending"),
        author_actor,
    )
    .await;
    assert_rpc_ok(
        run(
            &options,
            "cell_update",
            json!({"cell_id": pending, "visibility": "public"}),
            &author,
        )
        .await,
    );
    let s = run(&options, "cell_get", json!({"id": pending}), &stranger).await;
    assert_eq!(status_of(&s), 404, "author-published pending stays hidden");
    // Steward via the ids batch.
    let listed = assert_rpc_ok(
        run(
            &options,
            "cell_list",
            json!({"ids": [pending]}),
            &root_owner,
        )
        .await,
    );
    assert_eq!(
        listed["cells"].as_array().unwrap().len(),
        1,
        "steward ids read"
    );
    // Tombstone the root: the steward arm closes on every surface.
    pool.get()
        .await
        .unwrap()
        .execute("UPDATE cell SET deleted_at = now() WHERE id = $1", &[&root])
        .await
        .unwrap();
    let got = run(&options, "cell_get", json!({"id": pending}), &root_owner).await;
    assert_eq!(status_of(&got), 404, "tombstoned root: get");
    let listed = assert_rpc_ok(
        run(
            &options,
            "cell_list",
            json!({"ids": [pending]}),
            &root_owner,
        )
        .await,
    );
    assert!(
        listed["cells"].as_array().unwrap().is_empty(),
        "tombstoned root: list"
    );
    let m = run(
        &options,
        "cell_review",
        json!({"cell_id": pending, "verdict": "admit", "expected_revision": 0}),
        &root_owner,
    )
    .await;
    assert_eq!(status_of(&m), 404, "tombstoned root: review");
}

// -- possession-gated ref admission --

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
        data,
        Some("note"),
        Some(visibility),
        None,
        None,
        None,
        None,
        None,
        Some(created_by),
    )
    .await
    .expect("seed cell")
    .id
}

/// The whole wire error of a refused call, for comparing two refusals.
fn refusal_body(result: &Result<fuz_actions::ActionOutput, JsonrpcError>) -> (u16, Value) {
    match result {
        Err(error) => {
            let status = fuz_http::error_code_to_http_status(error.code);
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

fn not_held(result: &Result<fuz_actions::ActionOutput, JsonrpcError>) -> bool {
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
    let client = pool.get().await.unwrap();
    for table in ["fact", "fact_holder"] {
        client
            .execute(
                &format!("UPDATE {table} SET created_at = NOW() - INTERVAL '2 days'"),
                &[],
            )
            .await
            .unwrap();
    }
}

async fn fact_exists(pool: &Pool, hash: &str) -> bool {
    pool.get()
        .await
        .unwrap()
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM fact WHERE hash = $1)",
            &[&hash],
        )
        .await
        .unwrap()
        .get(0)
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
    assert_rpc_ok(run(&options, "cell_clone", json!({"source_id": source}), &bob).await);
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
            json!({"source_id": source, "deep": true}),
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
        json!({"source_id": source, "deep": true, "with_data_patch": {"extra": unstored_hash()}}),
        &bob,
    )
    .await;
    assert!(not_held(&patched), "{:?}", refusal(&patched));
    // The child's ref is not on the root: carrying it onto the root through a
    // patch is a new ref there.
    let moved = run(
        &options,
        "cell_clone",
        json!({"source_id": source, "with_data_patch": {"extra": attachment}}),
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
        json!({"source_id": hidden, "with_data_patch": {"extra": unstored}}),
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

// -- Root policy -------------------------------------------------------------

/// A directory policy reading the root's `policy` column: a contribution is
/// admitted when `root_policy[kind]` exists, born pending when that entry's
/// `review_required` is true. It accepts a policy whose entries are all
/// objects and refuses any other with `cell_policy_invalid`.
struct ReadsRootPolicy;

impl CellContributionAuthorize for ReadsRootPolicy {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        input: &'a CellContributionAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellContributionVerdict, JsonrpcError>> {
        let verdict = if input.root_id.is_none() {
            CellContributionVerdict::Allow {
                review_required: false,
            }
        } else {
            let kind = input.kind.as_deref().unwrap_or_default();
            input.root_policy.as_ref().and_then(|p| p.get(kind)).map_or(
                CellContributionVerdict::Deny,
                |rule| CellContributionVerdict::Allow {
                    review_required: rule
                        .get("review_required")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                },
            )
        };
        Box::pin(async move { Ok(verdict) })
    }

    fn validate_policy(&self, policy: &Value) -> Result<(), JsonrpcError> {
        if policy
            .as_object()
            .is_some_and(|rules| rules.values().all(Value::is_object))
        {
            Ok(())
        } else {
            Err(fuz_http::invalid_params(
                "invalid policy",
                Some(ERROR_CELL_POLICY_INVALID),
            ))
        }
    }
}

/// The `cell_policy_set` audit rows' metadata, oldest first.
async fn policy_set_audit_metadata(pool: &Pool) -> Vec<Value> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT metadata::text FROM audit_log WHERE event_type = 'cell_policy_set' ORDER BY seq",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| serde_json::from_str(&row.get::<_, String>(0)).unwrap())
        .collect()
}

/// A non-null policy write needs an authorizer that accepts it: none mounted,
/// or one keeping the default `validate_policy`, refuses it
/// `cell_policy_unsupported`; the mounted validator's own refusal answers
/// otherwise. Clearing a policy needs no authorizer.
#[tokio::test]
async fn policy_writes_need_an_authorizer_that_accepts_them() {
    let pool = DB.open().await;
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let root = seed_cell(&pool, "forum", CellVisibility::Public, owner_actor).await;
    let policy = json!({"post": {"review_required": true}});
    let unsupported = (400, "cell_policy_unsupported".to_owned());

    for (label, options) in [
        ("no authorizer", options_with(&pool, None)),
        ("default validate_policy", options(&pool)),
    ] {
        let created = run(
            &options,
            "cell_create",
            json!({"kind": "forum", "data": {}, "policy": policy}),
            &owner,
        )
        .await;
        assert_eq!(refusal(&created), unsupported, "{label}: create");
        let set = run(
            &options,
            "cell_policy_set",
            json!({"cell_id": root, "policy": policy}),
            &owner,
        )
        .await;
        assert_eq!(refusal(&set), unsupported, "{label}: set");
        let cleared = assert_rpc_ok(
            run(
                &options,
                "cell_policy_set",
                json!({"cell_id": root, "policy": null}),
                &owner,
            )
            .await,
        );
        assert_eq!(cleared["cell"]["policy"], Value::Null, "{label}: clear");
        // An explicit null on create is no policy.
        assert_rpc_ok(
            run(
                &options,
                "cell_create",
                json!({"kind": "forum", "data": {}, "policy": null}),
                &owner,
            )
            .await,
        );
    }
    assert_eq!(count_cells(&pool).await, 3, "no refused create wrote a row");

    let options = options_with(&pool, Some(Arc::new(ReadsRootPolicy)));
    for bad in [json!({"post": true}), json!({"post": [1]})] {
        let created = run(
            &options,
            "cell_create",
            json!({"kind": "forum", "data": {}, "policy": bad}),
            &owner,
        )
        .await;
        assert_eq!(
            refusal(&created),
            (400, ERROR_CELL_POLICY_INVALID.to_owned()),
            "{bad}"
        );
    }
    // A non-object is the schema's refusal, before any handler check.
    for bad in [json!([]), json!("post"), json!(1)] {
        match run(
            &options,
            "cell_policy_set",
            json!({"cell_id": root, "policy": bad}),
            &owner,
        )
        .await
        {
            Err(error) => {
                let status = fuz_http::error_code_to_http_status(error.code);
                assert_eq!(status.as_u16(), 400, "{bad}");
                assert!(error.data.is_none(), "{bad}: {error:?}");
            }
            Ok(_) => panic!("{bad}: a non-object policy was stored"),
        }
    }
    // `policy` is required on `cell_policy_set` (`null` clears; absent is no answer).
    match run(
        &options,
        "cell_policy_set",
        json!({"cell_id": root}),
        &owner,
    )
    .await
    {
        Err(error) => {
            let status = fuz_http::error_code_to_http_status(error.code);
            assert_eq!(status.as_u16(), 400);
        }
        Ok(_) => panic!("an absent policy was read as a clear"),
    }
    let created = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"kind": "forum", "data": {}, "policy": policy}),
            &owner,
        )
        .await,
    );
    assert_eq!(
        created["cell"]["policy"], policy,
        "the accepted policy is stored"
    );
}

/// `cell_policy_set` is manage-tier and root-only, and the policy is the
/// column — an editor rewriting the root's `data.policy` loosens nothing.
#[tokio::test]
async fn the_root_policy_is_the_managers_alone() {
    let pool = DB.open().await;
    let options = options_with(&pool, Some(Arc::new(ReadsRootPolicy)));
    let (owner, owner_actor) = seed(&pool, "owner").await;
    let (editor, editor_actor) = seed(&pool, "editor").await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let (author, _) = seed(&pool, "author").await;
    let reviewed = json!({"post": {"review_required": true}});
    let root = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"kind": "forum", "data": {}, "visibility": "public", "policy": reviewed}),
            &owner,
        )
        .await,
    )["cell"]["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let hidden_root = seed_cell(&pool, "forum", CellVisibility::Private, owner_actor).await;
    assert_rpc_ok(
        run(
            &options,
            "cell_grant_create",
            json!({
                "cell_id": root,
                "level": "editor",
                "principal": {"kind": "actor", "actor_id": editor_actor},
            }),
            &owner,
        )
        .await,
    );

    // The editor edits the root's content but not its policy.
    let open = json!({"post": {"review_required": false}});
    let refused = run(
        &options,
        "cell_policy_set",
        json!({"cell_id": root, "policy": open}),
        &editor,
    )
    .await;
    assert_eq!(refusal(&refused), (404, "cell_not_found".to_owned()));
    let edited = assert_rpc_ok(
        run(
            &options,
            "cell_update",
            json!({"cell_id": root, "data": {"policy": open}}),
            &editor,
        )
        .await,
    );
    assert_eq!(
        edited["cell"]["policy"], reviewed,
        "a data write leaves the policy"
    );
    // A contribution still reads the column: born pending.
    let post = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"kind": "post", "data": {}, "parent_id": root}),
            &author,
        )
        .await,
    );
    assert_eq!(
        post["cell"]["review_state"], "pending",
        "the policy the authorizer reads is the column, not `data.policy`"
    );
    let post_id = post["cell"]["id"].as_str().unwrap().to_owned();

    // A stranger who can't view the root gets the mask.
    let masked = run(
        &options,
        "cell_policy_set",
        json!({"cell_id": hidden_root, "policy": open}),
        &stranger,
    )
    .await;
    assert_eq!(refusal(&masked), (404, "cell_not_found".to_owned()));

    // Root-only, on the verb and at create.
    let on_contribution = run(
        &options,
        "cell_policy_set",
        json!({"cell_id": post_id, "policy": open}),
        &author,
    )
    .await;
    assert_eq!(
        refusal(&on_contribution),
        (400, "cell_policy_root_only".to_owned())
    );
    let beside_parent = run(
        &options,
        "cell_create",
        json!({"kind": "post", "data": {}, "parent_id": root, "policy": open}),
        &author,
    )
    .await;
    assert_eq!(
        refusal(&beside_parent),
        (400, "cell_policy_root_only".to_owned())
    );
    assert!(
        policy_set_audit_metadata(&pool).await.is_empty(),
        "no refused set is audited"
    );

    // The owner sets it; the row and the audit agree.
    let set = assert_rpc_ok(
        run(
            &options,
            "cell_policy_set",
            json!({"cell_id": root, "policy": open}),
            &owner,
        )
        .await,
    );
    assert_eq!(set["cell"]["policy"], open);
    let live = assert_rpc_ok(
        run(
            &options,
            "cell_create",
            json!({"kind": "post", "data": {}, "parent_id": root}),
            &author,
        )
        .await,
    );
    assert_eq!(
        live["cell"]["review_state"], "admitted",
        "the new policy governs"
    );
    assert_rpc_ok(
        run(
            &options,
            "cell_policy_set",
            json!({"cell_id": root, "policy": null}),
            &owner,
        )
        .await,
    );
    assert_eq!(
        policy_set_audit_metadata(&pool).await,
        vec![
            json!({"cell_id": root, "policy": open, "previous_policy": reviewed}),
            json!({"cell_id": root, "policy": null, "previous_policy": open}),
        ]
    );
    let denied = run(
        &options,
        "cell_create",
        json!({"kind": "post", "data": {}, "parent_id": root}),
        &author,
    )
    .await;
    assert_eq!(
        refusal(&denied),
        (403, "cell_create_forbidden".to_owned()),
        "a cleared policy admits nothing under this authorizer"
    );

    // A clone of a root with a policy is born without one.
    assert_rpc_ok(
        run(
            &options,
            "cell_policy_set",
            json!({"cell_id": root, "policy": reviewed}),
            &owner,
        )
        .await,
    );
    let clone = assert_rpc_ok(
        run(
            &options,
            "cell_clone",
            json!({"source_id": root}),
            &stranger,
        )
        .await,
    );
    assert_eq!(
        clone["cell"]["policy"],
        Value::Null,
        "a clone has no policy"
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
    let client = pool.get().await.unwrap();
    let grants: i64 = client
        .query_one("SELECT count(*) FROM cell_grant", &[])
        .await
        .unwrap()
        .get(0);
    let audits: i64 = client
        .query_one(
            "SELECT count(*) FROM audit_log WHERE event_type = 'cell_grant_create'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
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
    let level: String = pool
        .get()
        .await
        .unwrap()
        .query_one("SELECT level FROM cell_grant WHERE id = $1", &[&id])
        .await
        .unwrap()
        .get(0);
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
fn refusal_wire(result: &Result<fuz_actions::ActionOutput, JsonrpcError>) -> Value {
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

/// The `(parent_id, position, child_id)` slots of `parent`, read raw.
async fn item_slots(pool: &Pool, parent: Uuid) -> Vec<(String, Uuid)> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT position, child_id FROM cell_item WHERE parent_id = $1 ORDER BY position",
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
    pool.get()
        .await
        .unwrap()
        .query_one(
            "SELECT count(*) FROM audit_log WHERE event_type = 'cell_item_move'",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

/// `cell_item_move` reaches only the slots forward `cell_item_list` shows: an
/// editor moving a slot whose child is hidden from them, or soft-deleted, gets
/// the empty slot's body — `404 cell_item not found`, reason `cell_not_found`
/// — moving onto a free key and onto an occupied one alike (never
/// `cell_item_position_taken`), with the slot unchanged and no audit row. A
/// caller who can view the child moves it, and so does a global admin.
/// Occupancy stays visible by design: a listed slot moved onto a hidden
/// child's key is `position_taken`, and item and field deletes of a hidden
/// edge answer `deleted: true`.
#[tokio::test]
async fn item_move_reaches_only_listed_slots() {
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
        assert!(
            query_cell_delete(&client, tombstoned, Some(owner_actor))
                .await
                .unwrap()
        );
    }
    let slots_before = item_slots(&pool, parent).await;
    let move_slot = |caller: &AccountRow, from: &str, to: &str| {
        let params = json!({"parent_id": parent, "position": from, "new_position": to});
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
    assert_eq!(moved["item"]["child_id"], json!(hidden));
    assert_eq!(moved["item"]["position"], json!("m0"));
    let moved = assert_rpc_ok(move_slot(&admin, "m0", "a0").await);
    assert_eq!(moved["item"]["child_id"], json!(hidden));
    assert_eq!(count_move_audits(&pool).await, 2);

    // deletes reach a hidden edge: occupancy, never the child
    let deleted = assert_rpc_ok(
        run(
            &options,
            "cell_item_delete",
            json!({"parent_id": parent, "position": "a0"}),
            &editor,
        )
        .await,
    );
    assert_eq!(deleted, json!({"ok": true, "deleted": true}));
    let deleted = assert_rpc_ok(
        run(
            &options,
            "cell_field_delete",
            json!({"source_id": parent, "name": "link"}),
            &editor,
        )
        .await,
    );
    assert_eq!(deleted, json!({"ok": true, "deleted": true}));
}
