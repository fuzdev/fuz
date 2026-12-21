//! Cell RPC handlers + the self-contained [`build_cell_spec_set`].
//!
//! The generic verbs (`cell_create` / `cell_get` / `cell_update` /
//! `cell_delete` / `cell_list` / `cell_clone`) bound to canonical [`ActionSpec`]s. Consumers
//! concatenate [`build_cell_spec_set`] into their
//! [`fuz_actions::ActionRegistry`] exactly as they do
//! [`fuz_actions::auth_adapter::build_auth_spec_set`].
//!
//! Unlike the auth families (which live below `fuz_actions` and need the
//! `auth_adapter` lift), `fuz_cell` depends on `fuz_actions` directly and
//! builds its own specs — no adapter indirection.
//!
//! [`build_cell_spec_set`] also concatenates the `cell_grant_*`,
//! `cell_field_*`, and `cell_member_*` spec sets, and `cell_get` bundles the
//! forward fields + members (visibility-filtered, truncation-flagged).
//!
//! Cell write handlers emit their audit events in-tx (routing via
//! [`fuz_auth::AUDIT_EVENT_SPECS`]) atomically with the mutation. The wire
//! contract is the TS `cell_action_specs.ts` schemas.

use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_actions::action_context::ActionContext;
use fuz_actions::action_handler;
use fuz_actions::action_spec::ActionSpec;
use fuz_auth::{
    AuditEventType, AuditLogInput, AuthSpec, CredentialGate, ERROR_CURSOR_INVALID, IdAccess,
    ROLE_ADMIN, ROLE_GRANT_SCOPE_DESTROYED_REASON, RateLimitClass, RequestActorContext,
    RoleRegistry, emit_scope_teardown_audits, is_valid_fact_hash,
    query_role_grant_revoke_for_scope, query_scope_lock_exclusive,
};
use fuz_db::ActionDb;
use fuz_db::is_pg_unique_violation;
use fuz_db::list_page::{
    ListPageCursorGrammar, ListPageDirection, ListPageNaturalPosition, ListPagePosition,
    to_list_page,
};
use fuz_http::{InputShape, JsonrpcError, parse_strict_params, parse_strict_params_allowing_null};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cell_grant_action_specs::{
    CellGrantCreateAuthorize, CellGrantRevokeAuthorize, grant_to_value,
};
use crate::cell_ref_admission::require_new_refs_held;
use fuz_cell::cell_access_sql::{CellAccess, CellCaller};
use fuz_cell::cell_field_queries::{query_cell_field_list_for_source, query_cell_field_set};
use fuz_cell::cell_grant_queries::query_cell_grants_for_caller_in_cells;
use fuz_cell::cell_member_queries::{query_cell_member_insert, query_cell_member_list_for_list};
use fuz_cell::cell_queries::{
    CELL_LIST_LIMIT_DEFAULT, CELL_LIST_LIMIT_MAX, CellForCaller, CellListParams,
    query_cell_access_for_caller, query_cell_bump_revision, query_cell_create,
    query_cell_data_bytes, query_cell_delete, query_cell_for_caller, query_cell_get,
    query_cell_id_by_path, query_cell_list, query_cell_load_many_within, query_cell_lock_for_grant,
    query_cell_lock_for_write, query_cell_update,
};
use fuz_cell::cell_schema::{
    CELL_LIST_CURSOR_GRAMMAR, CellCloneInput, CellCreateInput, CellData, CellDeleteInput,
    CellGetInput, CellListInput, CellListOrderBy, CellRow, CellUpdateInput, cell_list_order_tag,
};
use fuz_cell::error::CellError;

/// Consumer-injectable per-kind validator for cell `data` payloads.
///
/// The Rust twin of TS `CellActionDeps.validate_data`. Threaded into
/// [`build_cell_spec_set`] and called as `(kind, data)` — `kind` is the cell's
/// top-level `kind` column, so the validator dispatches on it:
///
/// - `cell_create`: the input's `kind` and `data`;
/// - `cell_update` (only when a `data` payload is present): the existing
///   cell's `kind` (write-once, so the update can't change it) and the new
///   `data`;
/// - `cell_clone`: the source's `kind` (a clone inherits it) and the
///   **post-merge** data, for the root and every cloned member cell.
///
/// It answers yes or no, never rewrites: the handler stores the caller's data
/// as sent. A shape failure maps to a `JsonrpcError` (the consumer returns
/// `fuz_http::invalid_params`). `None` = pass-through (no per-kind
/// validation). The check is pure (no DB / auth context), so it's a plain
/// `Arc<dyn Fn>`.
pub type CellDataValidator =
    Arc<dyn Fn(Option<&str>, &Value) -> Result<(), JsonrpcError> + Send + Sync>;

/// What a [`CellCreateAuthorize`] gates on.
///
/// Mirrors the input arg of TS `CellCreateAuthorize.authorize` (`kind`,
/// `data`, `parent_id`, `parent_kind`, `root_id`).
/// Modeled on [`fuz_auth::role_grant_offer_action_specs::OfferCreateAuthorizeInput`].
#[derive(Debug, Clone)]
pub struct CellCreateAuthorizeInput {
    /// The cell's capability tag (the top-level `cell.kind` value, `Option`).
    pub kind: Option<String>,
    /// The wire `data` payload, for content-aware rules (a pre-screen, say).
    pub data: Value,
    /// The immediate container. `None` = a root creation (parentless);
    /// `Some` = a cell created under that parent.
    pub parent_id: Option<Uuid>,
    /// The immediate container's `kind` column, read by the handler with the
    /// parent — so an authorizer checks the parent → child edge (which kinds
    /// may sit under which) without a read of its own. `None` for a root
    /// creation and for a parent that is typeless.
    pub parent_kind: Option<String>,
    /// The governing root of the directory subtree, resolved by the handler
    /// from the parent (`parent.root_id ?? parent.id`). `None` for a root
    /// creation. A missing or soft-deleted root answers `cell_not_found`
    /// before the authorizer runs.
    pub root_id: Option<Uuid>,
}

/// A [`CellCreateAuthorize`]'s decision. The Rust twin of the TS
/// `CellCreateVerdict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellCreateVerdict {
    /// Refuse the create: a **403** `cell_create_forbidden` (the parent was
    /// viewable, or it is a root creation — an unviewable parent is already
    /// 404-masked upstream, before the authorizer runs).
    Deny,
    /// Admit the create.
    Allow,
}

/// Consumer-injectable authorization predicate for creates — the Rust twin of
/// TS `CellCreateAuthorize`.
///
/// **Parent-aware**: it gates both roots (`parent_id = None`) and cells
/// created under a parent (`parent_id = Some`). `cell_clone` consults it too:
/// every cell a clone writes is a parentless creation of the source's kind,
/// asked as a root.
///
/// **Object-safe** — dispatched as `Arc<dyn CellCreateAuthorize>` on the cold
/// create path (one DB-write request, vtable cost negligible). Async via
/// [`BoxFuture`] per the spine's dyn-trait carve-out.
///
/// It runs AFTER the per-kind [`CellDataValidator`] (the validator answers "is
/// `data` well-formed?"; the authorizer answers "may *this actor* create
/// *this kind* here?") and AFTER the handler has resolved `root_id` and
/// `parent_kind` from the parent (a `None` authorizer still resolves
/// `root_id` and 404-masks an unviewable parent or a missing or soft-deleted
/// root). Returns [`CellCreateVerdict::Allow`] / [`CellCreateVerdict::Deny`],
/// or `Err` for a hard error.
///
/// A rule needing more than the input (a content pre-screen, say) reads
/// through `db`, the request's own handle: every verb that asks has side
/// effects, so it is the request transaction, and the read sees the request's
/// snapshot with no second pool checkout. Run generic query functions over it
/// with [`fuz_db::action_db_dispatch!`]. **Read-only**: the authorizer
/// decides, it never writes — a write would commit or roll back with the
/// create, and nothing enforces this but the impl.
pub trait CellCreateAuthorize: Send + Sync {
    fn authorize<'a>(
        &'a self,
        auth: &'a RequestActorContext,
        input: &'a CellCreateAuthorizeInput,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellCreateVerdict, JsonrpcError>>;
}

// -- Error reasons (mirror TS `cell_action_specs.ts`) -----------------------

/// Cell id/path did not resolve, or the caller can't view it (IDOR mask).
pub const ERROR_CELL_NOT_FOUND: &str = "cell_not_found";
/// Non-admin caller supplied a `path` write.
pub const ERROR_CELL_PATH_ADMIN_ONLY: &str = "cell_path_admin_only";
/// A `path` write collided with an existing active cell's path.
pub const ERROR_CELL_PATH_TAKEN: &str = "cell_path_taken";
/// Non-manage-tier caller tried to change `cell.visibility`.
pub const ERROR_CELL_VISIBILITY_MANAGE_ONLY: &str = "cell_visibility_manage_only";
/// `cell_get` input lacked both `id` and `path`.
pub const ERROR_CELL_GET_REQUIRES_ID_OR_PATH: &str = "cell_get_requires_id_or_path";
/// A `cell_list` caller with no acting actor — unauthenticated, or
/// account-grain (an account with several actors naming none in `acting`) —
/// passed a `created_by` filter.
pub const ERROR_CELL_LIST_CREATED_BY_REQUIRES_AUTH: &str = "cell_list_created_by_requires_auth";
/// A `cell_list` caller with no acting actor passed `shared_with: 'me'`.
pub const ERROR_CELL_LIST_SHARED_WITH_REQUIRES_AUTH: &str = "cell_list_shared_with_requires_auth";
/// `cell_list` was given `ids` beside `limit`, `cursor`, `order_by` or
/// `order_direction`.
///
/// An `ids` batch is never paged: it answers every live cell it names that
/// the caller may view, up to `CELL_LIST_LIMIT_MAX` ids, with `next_cursor:
/// null`, so a page field beside it would only cut the batch short.
pub const ERROR_CELL_LIST_IDS_UNPAGED: &str = "cell_list_ids_unpaged";
/// Wire-supplied `data` carried a `"kind"` key.
///
/// `kind` is the top-level `cell.kind` column (single source of truth), so a
/// `kind` inside `data` is rejected fail-loud on `cell_create` /
/// `cell_update` / `cell_clone`.
pub const ERROR_CELL_KIND_IN_DATA: &str = "cell_kind_in_data";

/// `cell_create` was given an empty-string `kind`.
///
/// `kind` is a non-empty capability tag or absent — `None` is the typeless
/// state, so `""` (a tag that tags nothing) is rejected fail-loud, keeping
/// `kind` a clean `null | non-empty-string` on both spines.
pub const ERROR_CELL_KIND_EMPTY: &str = "cell_kind_empty";

/// The parent-aware [`CellCreateAuthorize`] returned
/// [`CellCreateVerdict::Deny`] on a create for a
/// **viewable** parent (or a root creation).
///
/// "You see it, you can't create here." A **403** `forbidden`, distinct
/// from the create-path **404** mask used when the parent itself isn't viewable.
pub const ERROR_CELL_CREATE_FORBIDDEN: &str = "cell_create_forbidden";

/// A non-admin write's `data` introduces a fact ref the acting actor does not
/// hold.
///
/// A **403** `forbidden`. A ref is new when the write's derived refs carry a
/// hash its base doesn't — nothing on `cell_create`, the cell's current refs
/// on `cell_update`, the source row's refs on `cell_clone` — and held when the
/// acting actor has put the fact's bytes (a `fact_holder` row). The answer
/// reads holder rows only, so it is the same for a fact that is stored and one
/// that isn't. The gate is the `cell_ref_admission` module.
pub const ERROR_CELL_REF_NOT_HELD: &str = "cell_ref_not_held";

/// `cell_clone` would copy more than one call may.
///
/// A **400**. Past [`CELL_RELATIONS_BUNDLE_LIMIT`] fields or members, or
/// [`CELL_CLONE_DATA_BYTES_MAX`] of `data`, the patched root's included. Only what the
/// caller may view is counted, so the answer says nothing of hidden members.
pub const ERROR_CELL_CLONE_TOO_LARGE: &str = "cell_clone_too_large";

/// `cell_create` keys whose TS twin is `optional(nullable(…))`, so an
/// explicit `null` is a spelling of "absent" rather than a refusal.
///
/// Every other key on the input — `visibility` and `acting` included — is
/// `optional` alone, and `fuz_http::parse_strict_params_allowing_null` holds
/// those to the same `-32602` the twin gives.
const CELL_CREATE_NULLABLE: &[&str] = &["kind", "path", "parent_id"];

/// `cell_update` keys whose TS twin admits `null`. `path` is the tri-state
/// write (absent keeps, `null` clears, a string sets), so `null` is the
/// clearing spelling and not an absent value.
const CELL_UPDATE_NULLABLE: &[&str] = &["path"];

/// `cell_list` keys whose TS twin is `optional(nullable(…))`: a `null`
/// `cursor` is the first page, as an absent one is.
const CELL_LIST_NULLABLE: &[&str] = &["cursor"];

/// Upper bound on `cell.path` length (mirrors the TS `CellPath` brand:
/// `.min(1).max(256)`). The cell layer imposes no path *grammar* — only
/// non-empty + a sane ceiling.
pub const CELL_PATH_LENGTH_MAX: usize = 256;

/// Upper bound on a wire `kind`, in UTF-16 code units.
///
/// Applies on `cell_create` and to the `cell_list` filter (mirrors the TS
/// `CELL_KIND_LENGTH_MAX`). The cell layer imposes no `kind` *grammar*; the
/// tag is copied into every audit row the cell's mutations write, so it is
/// bounded where it enters. The same value as `fuz_cell`'s
/// `CELL_FIELD_NAME_LENGTH_MAX`.
pub const CELL_KIND_LENGTH_MAX: usize = 64;

/// Cap on the forward fields / members bundled into a `cell_get` response
/// (mirrors the TS `CELL_RELATIONS_BUNDLE_LIMIT`), counting the edges the
/// caller may view.
///
/// Beyond it the relation is `*_truncated: true` and the client paginates
/// via the explicit `cell_field_list` / `cell_member_list` verbs. A hidden edge
/// neither takes a slot nor counts.
///
/// Also the most fields, and the most members, one `cell_clone` copies; past it
/// the clone is [`ERROR_CELL_CLONE_TOO_LARGE`].
pub const CELL_RELATIONS_BUNDLE_LIMIT: i64 = 500;

/// Bound on the `data` one `cell_clone` writes: the new root's, its patch
/// merged, and in a deep clone each member cell, in bytes of jsonb text
/// (mirrors the TS `CELL_CLONE_DATA_BYTES_MAX`).
///
/// About a request body ([`fuz_http::DEFAULT_BODY_LIMIT_BYTES`]), so a clone,
/// which spends the same budget as a create, can't write many times what a
/// create can, nor grow a cell one patch at a time. jsonb text can exceed the
/// body a cell was written from, so a cell near the limit may not clone. Past
/// it the clone is [`ERROR_CELL_CLONE_TOO_LARGE`].
pub const CELL_CLONE_DATA_BYTES_MAX: i64 = 1024 * 1024;

/// Cap on a `cell_field_list` / `cell_member_list` page, forward and reverse
/// alike (mirrors the TS `CELL_RELATION_LIST_LIMIT_MAX`).
pub const CELL_RELATION_LIST_LIMIT_MAX: i64 = 500;

/// The page size a `cell_field_list` / `cell_member_list` call omitting `limit` gets.
///
/// Forward and reverse alike (mirrors the TS
/// `CELL_RELATION_LIST_LIMIT_DEFAULT`). Both lists are public reads, so an
/// omitted limit never means unbounded.
pub const CELL_RELATION_LIST_LIMIT_DEFAULT: i64 = 50;

/// Error reason: a relation list asked `with_cells` beside a `limit` past
/// `CELL_LIST_LIMIT_MAX`.
///
/// Its cells are at most one `cell_list` `ids` batch's worth, the most cells a
/// read answers at once (mirrors the TS
/// `ERROR_CELL_RELATION_LIST_WITH_CELLS_LIMIT`).
pub const ERROR_CELL_RELATION_LIST_WITH_CELLS_LIMIT: &str = "cell_relation_list_with_cells_limit";

// -- Small shared helpers ---------------------------------------------------

/// The shared `cell_not_found` 404 (IDOR mask — miss and unauthorized
/// share one shape).
pub(crate) fn cell_not_found() -> JsonrpcError {
    fuz_http::not_found("cell", Some(ERROR_CELL_NOT_FOUND))
}

/// Refuse `with_cells` beside a `limit` past `CELL_LIST_LIMIT_MAX`
/// ([`ERROR_CELL_RELATION_LIST_WITH_CELLS_LIMIT`]): a cells answer is one cell
/// read's worth at most, as an `ids` batch is. Twin of the TS relation list
/// handlers' check, after their endpoint check.
pub(crate) fn validate_with_cells_limit(
    with_cells: Option<bool>,
    limit: Option<i64>,
    method: &str,
) -> Result<(), JsonrpcError> {
    if with_cells == Some(true) && limit.is_some_and(|n| n > CELL_LIST_LIMIT_MAX) {
        return Err(fuz_http::invalid_params(
            &format!("{method} with_cells pages at most cell_list's cap"),
            Some(ERROR_CELL_RELATION_LIST_WITH_CELLS_LIMIT),
        ));
    }
    Ok(())
}

/// Validate an optional list `limit` (`1..=max` when present) for the list
/// verb `method` — the relation lists, `cell_list` and `cell_audit_list` — the twin of its
/// `pipe(number, integer, min_value(1), max_value(max))`.
pub(crate) fn validate_list_limit(
    limit: Option<i64>,
    max: i64,
    method: &str,
) -> Result<(), JsonrpcError> {
    if let Some(n) = limit
        && !(1..=max).contains(&n)
    {
        return Err(fuz_http::invalid_input_params(
            &format!("{method} limit must be 1-{max}"),
            None,
        ));
    }
    Ok(())
}

/// The one read and the gate every tier below shares: the cell at `cell_id`
/// with the caller's level on it, in one statement
/// ([`query_cell_for_caller`]), refused with the same [`cell_not_found`] for
/// a miss (a missing or soft-deleted id) and for a level `admits` refuses.
/// The tier wrappers say why that mask is the point. Twin of the TS
/// `require_cell_access`.
async fn require_cell_access<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    cell_id: Uuid,
    admits: fn(CellAccess) -> bool,
) -> Result<CellForCaller, JsonrpcError> {
    let read = query_cell_for_caller(client, auth, cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    match read {
        Some(read) if admits(read.access) => Ok(read),
        _ => Err(cell_not_found()),
    }
}

/// Load the cell at `cell_id` and gate an authenticated caller on view (a
/// level above [`CellAccess::None`]), 404-masking a miss and a denial alike,
/// in one query. Returns the loaded row and the level.
///
/// The read tier of the paths that already hold an actor: `cell_create`'s
/// parent and `cell_clone`'s source. The far end a write links to is checked
/// under the write's lock instead ([`require_link_end_viewable`]). Denial is
/// [`cell_not_found`] rather than a 403 because a 403 confirms the row exists
/// — a caller with no authority could otherwise walk ids and read a private
/// cell's existence off the difference between the two answers, so miss and
/// deny carry one wire shape (the IDOR mask), as on the TS twin.
///
/// [`require_viewable_cell_optional_auth`] is this gate for the public reads,
/// which admit an unauthenticated caller.
pub(crate) async fn require_viewable_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<CellForCaller, JsonrpcError> {
    require_viewable_cell_optional_auth(client, Some(auth), cell_id).await
}

/// Load the cell at `cell_id` and gate a possibly-unauthenticated caller on
/// view, 404-masking a miss and a denial alike, in one query. Returns the
/// loaded row and the level.
///
/// The public-read call sites of this tier — the four bidirectional
/// endpoints of `cell_field_list` / `cell_member_list`, whose specs are
/// `optional_identity`. Not every `optional_identity` read routes here:
/// `cell_get` reads the level itself, for its `can_edit` / `can_grant` flags,
/// and `cell_list` has no per-id gate at all
/// (its visibility predicate lives in the query).
///
/// A missing id and a hidden one cost the same one query. The mask is
/// [`require_viewable_cell`]'s, and it carries the most weight here — these
/// are the reads an anonymous prober can reach.
pub(crate) async fn require_viewable_cell_optional_auth<
    C: deadpool_postgres::GenericClient + ?Sized,
>(
    client: &C,
    auth: Option<&RequestActorContext>,
    cell_id: Uuid,
) -> Result<CellForCaller, JsonrpcError> {
    require_cell_access(client, auth, cell_id, |access| access != CellAccess::None).await
}

/// Load the cell at `cell_id` and gate the caller on manage
/// ([`CellAccess::Manage`]: a global admin or the owner), 404-masking a miss
/// and a denial alike, in one query. Returns the loaded row and the level.
///
/// The manage tier — `cell_delete` and the `cell_grant_create` / `cell_grant_list` ACL surfaces. Manage is
/// not a grant level. A viewer or an editor gets the same [`cell_not_found`] mask a
/// stranger does, though either may read the cell: the 404 keeps one refusal
/// shape across the tier, so a manage verb's answer never differs by what
/// grant the caller holds, as on the TS twin.
pub(crate) async fn require_manageable_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<CellForCaller, JsonrpcError> {
    require_cell_access(client, Some(auth), cell_id, |access| {
        access == CellAccess::Manage
    })
    .await
}

/// Gate the caller on edit of the cell a write targets, then lock it and gate
/// again: what every content write (`cell_update`, a field or member write) runs
/// before it decides anything else. Returns the locked row and the level read
/// under the lock, which every later decision of the write reads.
///
/// First the caller's level on an unlocked read
/// ([`query_cell_access_for_caller`], the level alone), refused as
/// [`cell_not_found`] on a miss and on a level below edit, so a refused caller
/// takes no lock. Then the row under [`query_cell_lock_for_write`], so two
/// writes to one cell take turns between their decisions and their writes (a
/// cell deleted since the first read is the same 404). Then the level again.
/// Every 404 is the one a miss answers: a 403 would confirm the row exists,
/// so a caller with no authority could walk ids and read a private cell's
/// existence off the difference (the IDOR mask), as on the TS twin.
///
/// The level under the lock is a second statement after it, never a column of
/// the locking `SELECT`: at READ COMMITTED a lock that waited re-reads only the
/// row it locked, while a subquery on `cell_grant` keeps the statement's first
/// snapshot, so a grant revoked during the wait would still admit.
///
/// A grant change locks the row too ([`lock_cell_for_grant_change`]), so one
/// that starts after the level read waits for the write's commit.
pub(crate) async fn lock_editable_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<CellForCaller, JsonrpcError> {
    let gate = query_cell_access_for_caller(client, Some(auth), cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    if !gate.is_some_and(CellAccess::edits) {
        return Err(cell_not_found());
    }
    let cell = query_cell_lock_for_write(client, cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)?;
    let access = query_cell_access_for_caller(client, Some(auth), cell.id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    match access {
        Some(access) if access.edits() => Ok(CellForCaller { cell, access }),
        _ => Err(cell_not_found()),
    }
}

/// Gate the caller on view of the far end a write links to
/// (`cell_field_set`'s `target`, `cell_member_insert`'s member cell), after the
/// write locked its own cell ([`lock_editable_cell`]). Without it a link would
/// be an existence oracle: a caller could point a field at any id and read the
/// answer off whether the write succeeded. A miss and a denial answer the same
/// [`cell_not_found`].
///
/// The level alone ([`query_cell_access_for_caller`]), read after the lock so
/// a grant revoked, a cell made private, or a cell deleted while the write
/// waited refuses the link. A residual remains: the far end isn't locked, so a
/// change to it that commits between this read and the write's commit still
/// lands after a link that answered. Closing it would take the far end's row
/// `FOR SHARE` here, grant changes taking `FOR NO KEY UPDATE` rather than
/// `FOR SHARE` so they conflict with it, and the two cells locked in id order,
/// which would serialize every edit that links a popular target. Twin of the
/// TS `require_link_end_viewable`.
pub(crate) async fn require_link_end_viewable<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<(), JsonrpcError> {
    let access = query_cell_access_for_caller(client, Some(auth), cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    match access {
        Some(access) if access != CellAccess::None => Ok(()),
        _ => Err(cell_not_found()),
    }
}

/// What [`lock_cell_for_grant_change`] answers: the locked row's `id` and
/// `created_by`, and the caller's level read under the lock. Twin of the TS
/// `{id, created_by, access}`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CellLockedForGrant {
    pub(crate) id: Uuid,
    pub(crate) created_by: Option<Uuid>,
    pub(crate) access: CellAccess,
}

/// Lock a grant change's cell and read the caller's level on it: the row
/// share-locked ([`query_cell_lock_for_grant`]), which conflicts with a
/// content write's lock ([`lock_editable_cell`]), so a write that read its
/// level before the change commits before the change does, and one that
/// locks after reads the changed level — a revoke or a downgrade that
/// answered is never followed by a write it should have refused. The level
/// is a second statement after the lock ([`query_cell_access_for_caller`]),
/// for the reason on [`lock_editable_cell`]. `None` when no live cell has the
/// id.
///
/// Call it after the verb decided on an unlocked read, so a refused caller
/// takes no lock: a share locker doesn't queue behind a waiting write, so
/// refused callers holding the row could starve the cell's writes.
///
/// Lock order: the grantee's account row first (`cell_grant_create`), then
/// this, then the grant row.
pub(crate) async fn lock_cell_for_grant_change<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<Option<CellLockedForGrant>, JsonrpcError> {
    let Some(cell) = query_cell_lock_for_grant(client, cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
    else {
        return Ok(None);
    };
    let access = query_cell_access_for_caller(client, Some(auth), cell.id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    Ok(access.map(|access| CellLockedForGrant {
        id: cell.id,
        created_by: cell.created_by,
        access,
    }))
}

/// Move a cell's `revision` on by one after a direct content write made
/// through a sibling table (a field on the cell, a member of it). A cell
/// deleted since its lock can't be — the lock holds — so a miss is the 404
/// mask.
pub(crate) async fn bump_cell_revision<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    cell_id: Uuid,
) -> Result<i32, JsonrpcError> {
    query_cell_bump_revision(client, cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)
}

/// A row's `CellJson` wire value as a caller at `access` sees it — the one
/// way a [`CellRow`] reaches the wire, since it doesn't serialize.
///
/// `updated_by` is `null` below edit and `grant_count` below manage, so
/// who last edited a cell and how many grants it carries are told only to
/// those who could act on them. `created_by` stays, as the byline. The level
/// is required, so no verb answers a cell without one. Twin of the TS
/// `to_cell_json`; a consumer answering cells of its own projects them through
/// it, with the level [`fuz_cell::cell_queries::CellListRow`] or
/// [`fuz_cell::cell_queries::query_cell_for_caller`] reads. Every key is
/// present, a null included.
#[must_use]
pub fn cell_to_value(row: &CellRow, access: CellAccess) -> Value {
    json!({
        "id": row.id,
        "data": row.data,
        "kind": row.kind,
        "visibility": row.visibility,
        "path": row.path,
        "refs": row.refs,
        "parent_id": row.parent_id,
        "root_id": row.root_id,
        "revision": row.revision,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "deleted_at": row.deleted_at,
        "created_by": row.created_by,
        "updated_by": if access.edits() { row.updated_by } else { None },
        "grant_count": (access == CellAccess::Manage).then_some(row.grant_count),
    })
}

/// Emit a cell-domain audit event for the caller, routing per
/// [`fuz_auth::AUDIT_EVENT_SPECS`] (in-tx on success — atomic with the
/// mutation). Shared by the grant / field / member handlers too; `metadata`
/// is the per-event envelope (IDs). `db` must be the handler's tx client so the audit row commits
/// with the state row.
pub(crate) async fn emit_cell_audit<C: deadpool_postgres::GenericClient + ?Sized>(
    ctx: &ActionContext<'_>,
    db: &C,
    auth: &RequestActorContext,
    event_type: AuditEventType,
    metadata: Value,
) -> Result<(), JsonrpcError> {
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(event_type)
            .actor(auth.actor.id)
            .account(auth.account.id)
            .ip(ctx.client_ip.clone())
            .metadata(metadata),
    )
    .await
}

/// Build the `{cell_id, kind?, path?}` envelope shared by `cell_create` /
/// `cell_update` / `cell_delete` audit rows (mirrors the TS
/// `CellAuditMetadata`). `kind` / `path` are omitted when absent.
fn cell_mutation_metadata(row: &CellRow) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("cell_id".to_owned(), json!(row.id));
    if let Some(kind) = &row.kind {
        map.insert("kind".to_owned(), json!(kind));
    }
    if let Some(path) = &row.path {
        map.insert("path".to_owned(), json!(path));
    }
    Value::Object(map)
}

/// Map a [`CellError`] to a JSON-RPC error. On a path-bearing write, a
/// unique violation is the `idx_cell_path_unique` collision → `conflict`
/// (409); everything else is an opaque internal error.
pub(crate) fn map_cell_error(err: CellError, path_write: bool) -> JsonrpcError {
    match err {
        CellError::Db(e) if path_write && is_pg_unique_violation(&e) => {
            fuz_http::conflict("cell.path is already taken", Some(ERROR_CELL_PATH_TAKEN))
        }
        CellError::Db(e) => fuz_http::internal_error_with_source("cell query failed", &e),
        decode @ (CellError::Decode(_) | CellError::DecodeJson { .. }) => {
            fuz_http::internal_error_with_source("cell row decode failed", &decode)
        }
    }
}

/// Reject a `path` write outside `[1, CELL_PATH_LENGTH_MAX]` characters
/// (mirrors the TS `CellPath` brand). The wire structs are duck-typed
/// (no schema layer on the Rust spine), so length is
/// enforced here in the handler. The count is UTF-16 code units, which is
/// what `String.length` — and so the brand's `bounded_string` — measures, so
/// an astral-plane character costs two on both spines.
fn validate_cell_path(path: &str) -> Result<(), JsonrpcError> {
    let len = path.encode_utf16().count();
    if len == 0 || len > CELL_PATH_LENGTH_MAX {
        return Err(fuz_http::invalid_input_params(
            "cell.path must be 1-256 characters",
            None,
        ));
    }
    Ok(())
}

/// Reject a wire `kind` longer than [`CELL_KIND_LENGTH_MAX`].
///
/// Mirrors the TS `bounded_string({max: CELL_KIND_LENGTH_MAX})` on `cell_create` and
/// the `cell_list` filter. Like [`validate_cell_path`], the count is UTF-16
/// code units, and the refusal is a schema-shaped `invalid_params` with no
/// reason. An empty `kind` passes here: `cell_create` refuses it separately
/// (`cell_kind_empty`), and as a `cell_list` filter it matches nothing.
fn validate_cell_kind_length(kind: &str) -> Result<(), JsonrpcError> {
    if kind.encode_utf16().count() > CELL_KIND_LENGTH_MAX {
        return Err(fuz_http::invalid_input_params(
            "cell.kind must be at most 64 characters",
            None,
        ));
    }
    Ok(())
}

/// Reject a `cell_list` `ref` filter that isn't a wire fact hash (mirrors the
/// TS `FactHashSchema`). The wire key is `ref` — `ref_hash` is the Rust field
/// name behind serde's rename — so the message names `ref`. Refusing here
/// rather than running the filter keeps an off-grammar address from reading
/// as an honest empty page on one spine and `invalid_params` on the other.
fn validate_cell_list_ref(ref_hash: &str) -> Result<(), JsonrpcError> {
    if !is_valid_fact_hash(ref_hash) {
        return Err(fuz_http::invalid_input_params(
            "cell_list ref must be a blake3 fact hash",
            None,
        ));
    }
    Ok(())
}

/// Reject a `"kind"` key inside a wire-supplied `data` object (single source
/// of truth — `kind` is the top-level `cell.kind` column). Fail-loud, applied
/// to `cell_create` / `cell_update` / `cell_clone` data inputs. A non-object
/// `data` (or one without the key) passes.
pub(crate) fn reject_kind_in_data(data: &Value) -> Result<(), JsonrpcError> {
    if data.get("kind").is_some() {
        return Err(fuz_http::invalid_params(
            "cell.data must not contain `kind` (it is a top-level field)",
            Some(ERROR_CELL_KIND_IN_DATA),
        ));
    }
    Ok(())
}

// -- Handlers (generic over the resolved client) ----------------------------

async fn handle_create<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellCreateInput,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellCreateAuthorize>>,
) -> Result<Value, JsonrpcError> {
    // Schema-level on the twin, so it answers ahead of every handler check.
    if let Some(kind) = &input.kind {
        validate_cell_kind_length(kind)?;
    }
    // Admin gate before path-length validation (matches TS precedence): a
    // non-admin supplying any `path` gets `cell_path_admin_only`, not a
    // length error — so the length rule never leaks to unauthorized callers.
    let path_write = input.path.is_some();
    if path_write && !auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(fuz_http::forbidden(
            "cell.path is admin-only",
            Some(ERROR_CELL_PATH_ADMIN_ONLY),
        ));
    }
    if let Some(path) = &input.path {
        validate_cell_path(path)?;
    }
    // Input-shape checks run AFTER the authz gate (matching TS + the clone
    // path): `kind` is the top-level column, so a `kind` inside `data` is a
    // single-source-of-truth violation, and an empty `kind` is rejected (a tag
    // tags nothing — `None` is the typeless state, keeping `kind` a clean
    // `null | non-empty-string`).
    reject_kind_in_data(input.data.as_value())?;
    if input.kind.as_deref() == Some("") {
        return Err(fuz_http::invalid_params(
            "cell.kind must not be empty (use null for a typeless cell)",
            Some(ERROR_CELL_KIND_EMPTY),
        ));
    }
    // Per-kind data-shape validation (TS `validate_data_or_throw` at create).
    if let Some(validate) = validator {
        validate(input.kind.as_deref(), input.data.as_value())?;
    }
    // Directory tree: resolve the governing `root_id` from the parent. This
    // runs whether or not an authorizer is mounted — `root_id` is written
    // regardless, and an unviewable parent 404-masks the attempt (the same IDOR
    // mask the read path uses; never reveals a hidden container). A root
    // creation (`parent_id = None`) has `root_id = None`. When the parent is
    // not the root, the root is read **in-tx** for its liveness: a missing or
    // soft-deleted root answers `cell_not_found` like a missing parent (soft
    // delete doesn't cascade, so a live parent can sit under a tombstoned
    // root), so nothing is written pointing at the tombstone, and an
    // authorizer never sees a root id it can't read.
    let (root_id, parent_kind) = if let Some(parent_id) = input.parent_id {
        let parent = require_viewable_cell(client, auth, parent_id).await?.cell;
        let rid = parent.root_id.unwrap_or(parent.id);
        if rid != parent.id {
            query_cell_get(client, rid)
                .await
                .map_err(|e| map_cell_error(e, false))?
                .ok_or_else(cell_not_found)?;
        }
        (Some(rid), parent.kind)
    } else {
        (None, None)
    };
    // Creation-capability gate — the opt-in parent-aware
    // `CellCreateAuthorize`. Runs after the validator (shape) and after the
    // parent-resolve (so a hidden parent already 404-masked). `Deny` for a
    // *viewable* parent / a root creation is a 403 `forbidden` (not the 404
    // mask).
    if let Some(authorize) = authorizer {
        let authz_input = CellCreateAuthorizeInput {
            kind: input.kind.clone(),
            data: input.data.as_value().clone(),
            parent_id: input.parent_id,
            parent_kind,
            root_id,
        };
        if authorize.authorize(auth, &authz_input, &ctx.db).await? == CellCreateVerdict::Deny {
            return Err(fuz_http::forbidden(
                "cell creation is not permitted here",
                Some(ERROR_CELL_CREATE_FORBIDDEN),
            ));
        }
    }
    // Possession-gated ref admission — every ref is new on a create.
    require_new_refs_held(client, auth, None, input.data.as_value()).await?;
    let row = query_cell_create(
        client,
        input.data.as_value(),
        input.kind.as_deref(),
        input.visibility,
        input.path.as_deref(),
        input.parent_id,
        root_id,
        Some(auth.actor.id),
    )
    .await
    .map_err(|e| map_cell_error(e, path_write))?;
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellCreate,
        cell_mutation_metadata(&row),
    )
    .await?;
    // the creator owns the cell it made
    Ok(json!({ "cell": cell_to_value(&row, CellAccess::Manage) }))
}

async fn handle_get<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellGetInput,
) -> Result<Value, JsonrpcError> {
    // The `path` lookup key takes the same `CellPath` grammar a `path` write
    // does — the twin declares one branded type for both, so an off-grammar
    // path must be `invalid_params` here rather than a guaranteed lookup miss.
    if let Some(path) = &input.path {
        validate_cell_path(path)?;
    }
    // `id` precedence; both absent ⇒ invalid_params, as the TS handler's
    // guard answers (its schema leaves both optional). A path resolves to its
    // live cell's id, then reads as an id does.
    let id = if let Some(id) = input.id {
        Some(id)
    } else if let Some(path) = &input.path {
        query_cell_id_by_path(client, path)
            .await
            .map_err(|e| map_cell_error(e, false))?
    } else {
        return Err(fuz_http::invalid_params(
            "cell_get requires id or path",
            Some(ERROR_CELL_GET_REQUIRES_ID_OR_PATH),
        ));
    };
    // One read: the cell and the caller's level on it. A miss and a cell the
    // caller can't view answer the same 404, so a private cell's existence
    // doesn't leak.
    let read = match id {
        Some(id) => query_cell_for_caller(client, auth, id)
            .await
            .map_err(|e| map_cell_error(e, false))?,
        None => None,
    };
    let Some(read) = read.filter(|read| read.access != CellAccess::None) else {
        return Err(cell_not_found());
    };
    let can_edit = read.access.edits();
    // `can_grant` gates the share UI — managing grants is a manage-tier
    // affordance (admin / owner), so it tracks `Manage` rather than the
    // broader `can_edit`.
    let can_grant = read.access == CellAccess::Manage;
    let access = read.access;
    let row = read.cell;
    // The bundle reads only edges whose far end the caller may view, the
    // filter applied before the limit, so hidden edges neither take a slot
    // nor count: `*_truncated` means more edges the caller may view. One read
    // past the cap detects truncation without a count query.
    let caller = CellCaller::new(auth);
    let raw_fields = query_cell_field_list_for_source(
        client,
        &caller,
        row.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let raw_members = query_cell_member_list_for_list(
        client,
        &caller,
        row.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let cap = usize::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap_or(usize::MAX);
    let fields_truncated = raw_fields.len() > cap;
    let members_truncated = raw_members.len() > cap;
    let fields: Vec<Value> = raw_fields[..raw_fields.len().min(cap)]
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|e| fuz_http::internal_error_with_source("cell field serialize failed", &e))?;
    let members: Vec<Value> = raw_members[..raw_members.len().min(cap)]
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|e| fuz_http::internal_error_with_source("cell member serialize failed", &e))?;
    Ok(json!({
        "cell": cell_to_value(&row, access),
        "fields": fields,
        "fields_truncated": fields_truncated,
        "members": members,
        "members_truncated": members_truncated,
        "can_edit": can_edit,
        "can_grant": can_grant,
    }))
}

async fn handle_update<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellUpdateInput,
    validator: Option<&CellDataValidator>,
) -> Result<Value, JsonrpcError> {
    // Validate a real path *value* write (not a clear-to-null).
    if let Some(Some(path)) = &input.path {
        validate_cell_path(path)?;
    }
    // Any present `path` (incl. explicit null) is admin-only. Check before
    // the fetch so non-admins can't probe existence by varying `path`.
    let path_provided = input.path.is_some();
    if path_provided && !auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(fuz_http::forbidden(
            "cell.path is admin-only",
            Some(ERROR_CELL_PATH_ADMIN_ONLY),
        ));
    }
    // Gate on edit, lock the cell, and read the caller's level again under the
    // lock, so a grant revoked while the write waited refuses it (the 404
    // mask). Every check below reads the locked row and that level.
    let CellForCaller {
        cell: locked,
        access,
    } = lock_editable_cell(client, auth, input.cell_id).await?;
    // Visibility writes are manage-tier only — gated on an actual change so
    // a client round-tripping the unchanged value isn't rejected.
    if let Some(new_visibility) = input.visibility
        && new_visibility != locked.visibility
        && access != CellAccess::Manage
    {
        return Err(fuz_http::forbidden(
            "cell.visibility is manage-tier only",
            Some(ERROR_CELL_VISIBILITY_MANAGE_ONLY),
        ));
    }
    // Input-shape checks run AFTER the authz gates (the can_edit 404 IDOR mask
    // fires first, so an unauthorized caller can't tell a malformed update from
    // a missing cell): a `kind` inside `data` is rejected (kind is the immutable
    // top-level column), then the per-kind data validator against the locked
    // row's kind.
    let data = input.data.as_ref().map(CellData::as_value);
    if let Some(data) = data {
        reject_kind_in_data(data)?;
    }
    if let (Some(validate), Some(data)) = (validator, data) {
        validate(locked.kind.as_deref(), data)?;
    }
    // A path *value* (not a clear-to-null) is the only thing that can hit
    // the unique index.
    let path_value_write = matches!(input.path, Some(Some(_)));
    let path_arg = input.path.as_ref().map(Option::as_deref);
    // Possession-gated ref admission against the locked row's refs: refs the
    // cell already carries stay, whoever introduced them.
    if let Some(data) = data {
        require_new_refs_held(client, auth, locked.refs.as_deref(), data).await?;
    }
    let updated = query_cell_update(
        client,
        input.cell_id,
        data,
        input.visibility,
        path_arg,
        Some(Some(auth.actor.id)),
    )
    .await
    .map_err(|e| map_cell_error(e, path_value_write))?;
    let Some(updated) = updated else {
        // The row is locked since `lock_editable_cell`, so no delete lands
        // first; the 404 mask if one ever does.
        return Err(cell_not_found());
    };
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellUpdate,
        cell_mutation_metadata(&updated),
    )
    .await?;
    Ok(json!({ "cell": cell_to_value(&updated, access) }))
}

async fn handle_delete<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellDeleteInput,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    let existing = require_manageable_cell(client, auth, input.cell_id)
        .await?
        .cell;
    // The cell may be a scope (`CellScopeExists`): take its scope lock
    // exclusive before the row, so a grant, an assign or an accept at it either
    // commits first or waits and reads it deleted. After the gate, so a
    // refused caller holds no lock; the read above locks no row.
    query_scope_lock_exclusive(client, input.cell_id)
        .await
        .map_err(|e| map_cell_error(e.into(), false))?;
    // Then the cell's row, before the teardown's grant rows: a content write
    // holds the row and then share-locks its role grants before its commit,
    // so a teardown that took those grants first would wait on the row and
    // deadlock with it. A miss raced another deleter.
    query_cell_lock_for_write(client, input.cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)?;
    // A cell of a registered scope kind's cell kind is a scope: its delete is
    // the scope's teardown, every active grant at it revoked and every pending
    // offer superseded, in this transaction (the lock above is re-entrant). A
    // miss below throws, rolling it back.
    let teardown = match existing.kind.as_deref() {
        Some(kind) if roles.cell_kind_is_scope(kind) => Some(
            query_role_grant_revoke_for_scope(
                client,
                input.cell_id,
                Some(auth.actor.id),
                Some(ROLE_GRANT_SCOPE_DESTROYED_REASON),
            )
            .await
            .map_err(|e| map_cell_error(e.into(), false))?,
        ),
        _ => None,
    };
    let deleted = query_cell_delete(client, input.cell_id, Some(auth.actor.id))
        .await
        .map_err(|e| map_cell_error(e, false))?;
    if !deleted {
        // The row is locked above, so no other delete lands first; the 404
        // mask if one ever does.
        return Err(cell_not_found());
    }
    if let Some(teardown) = &teardown {
        emit_scope_teardown_audits(
            ctx.audit,
            ctx.post_commit_effects,
            client,
            auth,
            ctx.client_ip.clone(),
            teardown,
            input.cell_id,
            ROLE_GRANT_SCOPE_DESTROYED_REASON,
        )
        .await?;
    }
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellDelete,
        cell_mutation_metadata(&existing),
    )
    .await?;
    Ok(json!({ "ok": true, "deleted": true }))
}

/// A relation list's far-end cells, `with_cells`: each id's cell once, in the
/// order `ids` first names it, as the caller may see it — a live cell it may
/// view, with its level's two nulls ([`cell_to_value`]). The list already
/// kept only the edges whose far end the caller may view; one deleted or
/// hidden since that read is left out. The twin's `query_far_end_cells_json`.
pub(crate) async fn far_end_cells<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    ids: &[Uuid],
) -> Result<Value, JsonrpcError> {
    let mut distinct: Vec<Uuid> = Vec::with_capacity(ids.len());
    for id in ids {
        if !distinct.contains(id) {
            distinct.push(*id);
        }
    }
    if distinct.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let params = CellListParams {
        ids: Some(&distinct),
        kind: None,
        visibility: None,
        ref_hash: None,
        created_by: None,
        path_prefix: None,
        root_id: None,
        parent_id: None,
        caller: CellCaller::new(auth),
        shared_with_caller_only: false,
        order_by: CellListOrderBy::CreatedAt,
        order_direction: ListPageDirection::Desc,
        limit: i64::try_from(distinct.len()).unwrap_or(i64::MAX),
        after: None,
    };
    let rows = query_cell_list(client, &params)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let mut cells = Vec::with_capacity(rows.len());
    for id in &distinct {
        if let Some(row) = rows.iter().find(|r| r.cell.id == *id) {
            cells.push(cell_to_value(&row.cell, row.access));
        }
    }
    Ok(Value::Array(cells))
}

/// Read a relation list's cursor (`cell_member_list`, `cell_field_list`): a
/// string of either direction's grammar, under its field's declared reason
/// (`cursor_invalid`) as the twin's schema holds it, `None` when absent or
/// `null` — then held to the request's direction, `forward`'s grammar, after
/// the exactly-one check the twin's handler runs between the two
/// ([`relation_list_cursor_in_direction`]).
pub(crate) fn parse_relation_list_cursor(
    cursor: Option<&Value>,
    method: &str,
    grammars: [&ListPageCursorGrammar; 2],
) -> Result<Option<(&'static str, ListPageNaturalPosition)>, JsonrpcError> {
    let Some(cursor) = cursor else {
        return Ok(None);
    };
    cursor
        .as_str()
        .and_then(|c| grammars.iter().find_map(|g| g.parse_natural(c)))
        .map(Some)
        .ok_or_else(|| {
            fuz_http::invalid_input_params(
                &format!("{method} cursor is malformed"),
                Some(ERROR_CURSOR_INVALID),
            )
        })
}

/// A relation list cursor's position in the request's direction: a cursor
/// minted in the other names a tag `grammar` doesn't, and is refused
/// (`cursor_invalid`).
pub(crate) fn relation_list_cursor_in_direction(
    cursor: Option<(&'static str, ListPageNaturalPosition)>,
    method: &str,
    grammar: &ListPageCursorGrammar,
) -> Result<Option<ListPageNaturalPosition>, JsonrpcError> {
    match cursor {
        None => Ok(None),
        Some((tag, position)) if grammar.tags.contains(&tag) => Ok(Some(position)),
        Some(_) => Err(fuz_http::invalid_params(
            &format!("{method} cursor names another direction"),
            Some(ERROR_CURSOR_INVALID),
        )),
    }
}

/// Read a `cell_list` cursor's grammar: a string of
/// [`CELL_LIST_CURSOR_GRAMMAR`], with its tag. The twin's `CellListCursor`,
/// which its schema checks ahead of the handler.
fn parse_cell_list_cursor(cursor: &Value) -> Option<(&'static str, ListPagePosition)> {
    CELL_LIST_CURSOR_GRAMMAR.parse(cursor.as_str()?)
}

async fn handle_list<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellListInput,
) -> Result<Value, JsonrpcError> {
    if let Some(ref_hash) = &input.ref_hash {
        validate_cell_list_ref(ref_hash)?;
    }
    if let Some(kind) = &input.kind {
        validate_cell_kind_length(kind)?;
    }
    // The prefix filter is a `CellPath` on the twin, so it carries the same
    // grammar as a path write or a path lookup — an empty or over-long prefix
    // is refused rather than run as a `LIKE` that can never match.
    if let Some(prefix) = &input.path_prefix {
        validate_cell_path(prefix)?;
    }
    // Bound the batch-read set so a caller can't widen `id = ANY(...)`
    // past the page cap (mirrors the TS `ids.max(CELL_LIST_LIMIT_MAX)`).
    if input
        .ids
        .as_ref()
        .is_some_and(|ids| i64::try_from(ids.len()).map_or(true, |n| n > CELL_LIST_LIMIT_MAX))
    {
        return Err(fuz_http::invalid_input_params(
            "cell_list ids exceeds the maximum page size",
            None,
        ));
    }
    // An out-of-range page is refused, not clamped — the bounds of the TS
    // twin's `limit` (an integer in `[1, CELL_LIST_LIMIT_MAX]`), which carry
    // no reason. Every schema-twin check sits above the handler's reasoned
    // checks below: the twin's schema refuses before its handler runs.
    validate_list_limit(input.limit, CELL_LIST_LIMIT_MAX, "cell_list")?;
    // The remaining value grammar the twin's schema holds — `shared_with` is
    // `literal('me')`, `order_by` / `order_direction` are `literals` — refused
    // here too, still ahead of the handler's checks and with no reason.
    if let Some(sw) = input.shared_with.as_deref()
        && sw != "me"
    {
        return Err(fuz_http::invalid_input_params(
            "cell_list shared_with must be \"me\"",
            None,
        ));
    }
    let order_by = match input.order_by.as_deref() {
        None | Some("created_at") => CellListOrderBy::CreatedAt,
        Some("updated_at") => CellListOrderBy::UpdatedAt,
        Some(_) => {
            return Err(fuz_http::invalid_input_params(
                "cell_list order_by must be created_at or updated_at",
                None,
            ));
        }
    };
    let order_direction = match input.order_direction.as_deref() {
        None | Some("desc") => ListPageDirection::Desc,
        Some("asc") => ListPageDirection::Asc,
        Some(_) => {
            return Err(fuz_http::invalid_input_params(
                "cell_list order_direction must be asc or desc",
                None,
            ));
        }
    };
    // The cursor's grammar, under its field's declared reason, as the twin's
    // schema holds it: a cursor naming one of the list's tags. Last of the
    // schema-twin checks, as `cursor` is the twin's last field (`acting`,
    // before it there, is decoded before any of this): the twin names the
    // first issue's reason, so `cursor_invalid` answers only a request whose
    // other fields pass.
    let cursor = match &input.cursor {
        None => None,
        Some(cursor) => Some(parse_cell_list_cursor(cursor).ok_or_else(|| {
            fuz_http::invalid_input_params(
                "cell_list cursor is malformed",
                Some(ERROR_CURSOR_INVALID),
            )
        })?),
    };
    // An `ids` batch is never paged: a page field beside it would cut the
    // batch short with nothing saying so. A `null` cursor is the first page.
    let ids_batch = input.ids.is_some();
    if ids_batch
        && (input.limit.is_some()
            || cursor.is_some()
            || input.order_by.is_some()
            || input.order_direction.is_some())
    {
        return Err(fuz_http::invalid_params(
            "cell_list ids is not paged",
            Some(ERROR_CELL_LIST_IDS_UNPAGED),
        ));
    }
    // A caller with no acting actor — unauthenticated, or account-grain (an
    // account with several actors naming none), which `ctx.auth.actor()`
    // answers as `None` — is the anonymous caller. `created_by` from one is a
    // soft account-id enumeration probe, and `shared_with: 'me'` resolves to
    // the acting actor's grants, so both need an actor.
    if auth.is_none() && input.created_by.is_some() {
        return Err(fuz_http::invalid_params(
            "cell_list created_by requires authentication",
            Some(ERROR_CELL_LIST_CREATED_BY_REQUIRES_AUTH),
        ));
    }
    if auth.is_none() && input.shared_with.is_some() {
        return Err(fuz_http::invalid_params(
            "cell_list shared_with requires authentication",
            Some(ERROR_CELL_LIST_SHARED_WITH_REQUIRES_AUTH),
        ));
    }
    // A cursor is a position in the order that minted it, named by its tag:
    // under another order it is no position, and refused.
    let order_tag = cell_list_order_tag(order_by, order_direction);
    let after = match cursor {
        None => None,
        Some((tag, position)) if tag == order_tag => Some(position),
        Some(_) => {
            return Err(fuz_http::invalid_params(
                "cell_list cursor names another order",
                Some(ERROR_CURSOR_INVALID),
            ));
        }
    };
    let shared_with_caller_only = input.shared_with.is_some();
    // The caller the visibility predicate binds — anonymous when there is
    // no acting actor, so the public arm alone admits.
    let caller = CellCaller::new(auth);
    // A batch names at most `CELL_LIST_LIMIT_MAX` ids, so it fits one page of
    // the cap whole.
    let limit = if ids_batch {
        CELL_LIST_LIMIT_MAX
    } else {
        input.limit.unwrap_or(CELL_LIST_LIMIT_DEFAULT)
    };
    let params = CellListParams {
        ids: input.ids.as_deref(),
        kind: input.kind.as_deref(),
        visibility: input.visibility,
        ref_hash: input.ref_hash.as_deref(),
        created_by: input.created_by,
        path_prefix: input.path_prefix.as_deref(),
        root_id: input.root_id,
        parent_id: input.parent_id,
        caller,
        shared_with_caller_only,
        order_by,
        order_direction,
        // one past the page, to learn whether a next one exists
        limit: limit + 1,
        after,
    };
    let rows = query_cell_list(client, &params)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let page = to_list_page(
        rows.into_iter()
            .map(|row| ((row.cell, row.access), row.position))
            .collect(),
        usize::try_from(limit).unwrap_or(0),
        order_tag,
    )
    .map_err(|e| fuz_http::internal_error_with_source("cell_list page", &e))?;
    let items = page
        .items
        .iter()
        .map(|(cell, access)| cell_to_value(cell, *access))
        .collect::<Vec<Value>>();
    let mut response = serde_json::Map::new();
    response.insert("items".to_owned(), Value::Array(items));
    let next_cursor = if ids_batch { None } else { page.next_cursor };
    response.insert(
        "next_cursor".to_owned(),
        next_cursor.map_or(Value::Null, Value::String),
    );
    // On the `shared_with: 'me'` path, enrich with the caller's own admit
    // grants per cell so the UI can label each shared row. Omitted on every
    // other path (matches the optional `cell_grants` key in the TS output).
    if shared_with_caller_only && !page.items.is_empty() && auth.is_some() {
        let cell_ids: Vec<Uuid> = page.items.iter().map(|(cell, _)| cell.id).collect();
        let grant_rows = query_cell_grants_for_caller_in_cells(client, &cell_ids, &params.caller)
            .await
            .map_err(|e| map_cell_error(e, false))?;
        let mut cell_grants = serde_json::Map::new();
        for g in &grant_rows {
            let entry = cell_grants
                .entry(g.cell_id.to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(arr) = entry {
                arr.push(grant_to_value(g)?);
            }
        }
        response.insert("cell_grants".to_owned(), Value::Object(cell_grants));
    }
    Ok(Value::Object(response))
}

/// Shallow-merge `patch` over `source_data` (patch-last). `kind` is not
/// in `data` — it is the top-level `cell.kind` column, copied verbatim from the
/// source by [`clone_one_cell_row`] (a clone can't re-kind) — so the only
/// `data` guard here is rejecting a stray `"kind"` key in the patch (handled by
/// the caller via [`reject_kind_in_data`] before the merge).
fn merge_clone_data(source_data: &Value, patch: Option<&Value>) -> Value {
    patch.map_or_else(
        || source_data.clone(),
        |patch| {
            let mut base = source_data.clone();
            if let (Value::Object(base_map), Value::Object(patch_map)) = (&mut base, patch) {
                for (k, v) in patch_map {
                    base_map.insert(k.clone(), v.clone());
                }
            }
            base
        },
    )
}

/// Clone one cell row: merged `data`, the source's `kind` (copied verbatim —
/// a clone can't re-kind) + `visibility`, `path` nulled (admin-only paths can't
/// auto-clone), `created_by` the caller, and zero grants. Only the root takes a
/// `patch`; children clone verbatim.
///
/// Each cloned row is a creation — a fresh, unparented cell of the source's
/// kind — so the mounted [`CellCreateAuthorize`] gates it exactly as it
/// gates a parentless `cell_create`: [`CellCreateVerdict::Deny`] is the same 403
/// `cell_create_forbidden`. So clone is no side door past the
/// creation policy: a caller denied a root `cell_create` of some kind can't
/// clone a viewable cell of that kind into one they own.
///
/// Each row then passes ref admission against **its own source row's** refs:
/// what the source already carries is cloned without holding it, and only a
/// ref the root's `patch` adds needs possession.
async fn clone_one_cell_row<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    db: &ActionDb<'_>,
    source: &CellRow,
    auth: &RequestActorContext,
    patch: Option<&Value>,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellCreateAuthorize>>,
) -> Result<CellRow, JsonrpcError> {
    let data = merge_clone_data(&source.data, patch);
    // Per-kind data-shape validation on the POST-merge data (matches TS,
    // which validates the merged clone payload). Covers the patched root and
    // verbatim-cloned children alike.
    if let Some(validate) = validator {
        validate(source.kind.as_deref(), &data)?;
    }
    // Creation-capability gate, after the shape check (the `cell_create`
    // order). The clone is parentless, so no `parent_kind` / `root_id`.
    if let Some(authorize) = authorizer {
        let authz_input = CellCreateAuthorizeInput {
            kind: source.kind.clone(),
            data: data.clone(),
            parent_id: None,
            parent_kind: None,
            root_id: None,
        };
        if authorize.authorize(auth, &authz_input, db).await? == CellCreateVerdict::Deny {
            return Err(fuz_http::forbidden(
                "cell creation is not permitted here",
                Some(ERROR_CELL_CREATE_FORBIDDEN),
            ));
        }
    }
    // Possession-gated ref admission against the source row's refs: a clone
    // carries what the source already serves to this caller; a patch adding a
    // ref needs the caller to hold it.
    require_new_refs_held(client, auth, source.refs.as_deref(), &data).await?;
    // A clone is a fresh, unparented cell — the directory-tree columns
    // (`parent_id` / `root_id`) are not inherited from the source.
    query_cell_create(
        client,
        &data,
        source.kind.as_deref(),
        Some(source.visibility),
        None,
        None,
        None,
        Some(auth.actor.id),
    )
    .await
    .map_err(|e| map_cell_error(e, false))
}

/// The refusal of a clone past its bounds.
fn cell_clone_too_large() -> JsonrpcError {
    fuz_http::invalid_params(
        "cell is too large to clone",
        Some(ERROR_CELL_CLONE_TOO_LARGE),
    )
}

async fn handle_clone<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellCloneInput,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellCreateAuthorize>>,
) -> Result<Value, JsonrpcError> {
    // 404 covers miss + unviewable so clones can't probe private existence.
    let source = require_viewable_cell(client, auth, input.source_id)
        .await?
        .cell;
    // A `kind` inside the clone patch is rejected — kind is the immutable
    // top-level column (copied verbatim from the source), never in `data`.
    let patch = input.with_data_patch.as_ref().map(CellData::as_value);
    if let Some(patch) = patch {
        reject_kind_in_data(patch)?;
    }
    let deep = input.deep == Some(true);

    // Strict target-visibility: only edges whose target the caller may view
    // are read, so clone isn't a side door to owning edges into private cells.
    // The bound is on those alone, one read past it: counting the raw edges
    // would leak that some are hidden.
    let caller = CellCaller::new(Some(auth));
    let source_fields = query_cell_field_list_for_source(
        client,
        &caller,
        source.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let source_members = query_cell_member_list_for_list(
        client,
        &caller,
        source.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let cap = usize::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap_or(usize::MAX);
    if source_fields.len() > cap || source_members.len() > cap {
        return Err(cell_clone_too_large());
    }
    let root_bytes = query_cell_data_bytes(client, &merge_clone_data(&source.data, patch))
        .await
        .map_err(|e| map_cell_error(e, false))?;
    if root_bytes > CELL_CLONE_DATA_BYTES_MAX {
        return Err(cell_clone_too_large());
    }
    // Deep mode: bulk-load the member cells once (not a per-member get in the
    // loop). Every member weighs, not every distinct cell, since a cell held
    // at two positions is copied twice. Shallow mode copies edges and needs no
    // row loads.
    let member_cells: std::collections::HashMap<Uuid, CellRow> = if deep {
        let ids: Vec<Uuid> = source_members.iter().map(|m| m.member_id).collect();
        query_cell_load_many_within(
            client,
            &caller,
            &ids,
            CELL_CLONE_DATA_BYTES_MAX - root_bytes,
        )
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_clone_too_large)?
        .into_iter()
        .map(|c| (c.id, c))
        .collect()
    } else {
        std::collections::HashMap::new()
    };

    // Validate the patch and create the root before any relation copy — the
    // dispatcher wraps the whole handler in a transaction, so a later
    // failure rolls the root + its edges back together.
    let cloned_root =
        clone_one_cell_row(client, &ctx.db, &source, auth, patch, validator, authorizer).await?;

    // Outgoing fields copy shallowly — the clone points at the same targets
    // (fields are references, not contents).
    for f in &source_fields {
        query_cell_field_set(client, cloned_root.id, &f.name, f.target_id)
            .await
            .map_err(|e| map_cell_error(e, false))?;
    }

    // Members: deep clones each member cell and re-attaches it at the source
    // position (the clone's slot is fresh, no collision); shallow copies the
    // edge sharing both `member_id` and `position`.
    // `member_count` mirrors the TS metadata: deep-cloned member cells (0 in
    // shallow mode, where edges are merely copied). No skipped-member count is
    // tracked — surfacing it would leak the source's hidden-member count to
    // the cloner.
    let mut cloned_member_count: i64 = 0;
    for member in &source_members {
        let member_id = if deep {
            // Absent => deleted or turned private between the member read and
            // the bulk load; drop silently.
            let Some(cell) = member_cells.get(&member.member_id) else {
                continue;
            };
            let cloned =
                clone_one_cell_row(client, &ctx.db, cell, auth, None, validator, authorizer)
                    .await?;
            cloned_member_count += 1;
            cloned.id
        } else {
            member.member_id
        };
        query_cell_member_insert(client, cloned_root.id, &member.position, member_id)
            .await
            .map_err(|e| map_cell_error(e, false))?;
    }

    // Clone audit envelope (richer than the standard cell-mutation one):
    // `{source_id, new_id, deep, member_count, kind?}` — no skipped-member
    // count (it would leak the source's hidden-member count to the cloner).
    let mut meta = serde_json::Map::new();
    meta.insert("source_id".to_owned(), json!(source.id));
    meta.insert("new_id".to_owned(), json!(cloned_root.id));
    meta.insert("deep".to_owned(), json!(deep));
    meta.insert(
        "member_count".to_owned(),
        json!(if deep { cloned_member_count } else { 0 }),
    );
    if let Some(kind) = &source.kind {
        meta.insert("kind".to_owned(), json!(kind));
    }
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellClone,
        Value::Object(meta),
    )
    .await?;

    // the caller owns the clone it made
    Ok(json!({ "cell": cell_to_value(&cloned_root, CellAccess::Manage) }))
}

// -- Spec construction ------------------------------------------------------

/// The consumer's seams into [`build_cell_spec_set`].
///
/// No `Default`: [`Self::new`] takes the role registry and the create
/// authorizer, so leaving the authorizer out is a compile error, never a
/// silently open layer (`None` must be written). The other seams start
/// `None`; set them with struct update syntax.
#[expect(
    missing_debug_implementations,
    reason = "Arc-of-dyn and closure fields carry no Debug"
)]
pub struct CellSpecSetOptions {
    /// The role registry `cell_grant_create` validates role-shaped principals
    /// against — the instance the auth surface is built over, so the two role
    /// vocabularies are one — and `cell_delete` reads for the scope kinds whose
    /// scopes are cells ([`RoleRegistry::cell_kind_is_scope`]): deleting one
    /// tears its scope down. Twin of the TS `roles` option.
    pub roles: Arc<RoleRegistry>,
    /// The per-kind `data` validator (`None` = pass-through).
    pub validator: Option<CellDataValidator>,
    /// The opt-in [`CellCreateAuthorize`]: gates cell creation by the actor's
    /// capabilities (per cell-kind, per parent); `None` = open create. Each
    /// cell a clone writes is a parentless creation it gates.
    pub create_authorizer: Option<Arc<dyn CellCreateAuthorize>>,
    /// The opt-in [`CellGrantCreateAuthorize`] the manager's
    /// `cell_grant_create` passes through; `None` = no gate past the spine's.
    pub grant_create_authorizer: Option<Arc<dyn CellGrantCreateAuthorize>>,
    /// The opt-in [`CellGrantRevokeAuthorize`] that admits a scope's steward
    /// to `cell_grant_revoke` a scoped role-shaped grant; `None` = revoke is
    /// the manager's and the self-closer's alone.
    pub grant_revoke_authorizer: Option<Arc<dyn CellGrantRevokeAuthorize>>,
}

impl CellSpecSetOptions {
    /// The options over `roles` and `create_authorizer` (`None` = the open
    /// layer: open create), with no data validator and no grant authorizers.
    #[must_use]
    pub fn new(
        roles: Arc<RoleRegistry>,
        create_authorizer: Option<Arc<dyn CellCreateAuthorize>>,
    ) -> Self {
        Self {
            roles,
            validator: None,
            create_authorizer,
            grant_create_authorizer: None,
            grant_revoke_authorizer: None,
        }
    }
}

/// Build the canonical [`ActionSpec`] set for the cell layer.
///
/// Returns the cell layer's spec set — the core verbs plus the ACL / field /
/// member / audit verbs — each with its pinned rate-limit class, ready to
/// concatenate into a consumer's [`fuz_actions::ActionRegistry`]. Reads
/// (`cell_get` / `cell_list`) are `Public` (optional auth — per-row
/// view check runs in the handler); writes are `Authenticated`. The
/// consumer's seams arrive on [`CellSpecSetOptions`].
#[must_use]
pub fn build_cell_spec_set(options: CellSpecSetOptions) -> Vec<ActionSpec> {
    let CellSpecSetOptions {
        roles,
        validator,
        create_authorizer: authorizer,
        grant_create_authorizer,
        grant_revoke_authorizer,
    } = options;
    let mut specs = vec![
        ActionSpec::with_side_effects(
            "cell_create",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let validator = validator.clone();
                let authorizer = authorizer.clone();
                action_handler(move |params, ctx| {
                    let validator = validator.clone();
                    let authorizer = authorizer.clone();
                    Box::pin(async move {
                        let input: CellCreateInput =
                            parse_strict_params_allowing_null(params, CELL_CREATE_NULLABLE)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_create(
                                &ctx,
                                auth,
                                input,
                                validator.as_ref(),
                                authorizer.as_ref()
                            )
                        )
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        .with_id_access(&[("parent_id", IdAccess::View)]),
        ActionSpec::read_only(
            "cell_get",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            action_handler(move |params, ctx| {
                Box::pin(async move {
                    let input: CellGetInput = parse_strict_params(params)?;
                    fuz_db::action_db_call!(ctx, handle_get(ctx.auth.actor(), input))
                })
            }),
        )
        .with_rate_limit(RateLimitClass::Ip)
        .with_id_access(&[("id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            "cell_update",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let validator = validator.clone();
                action_handler(move |params, ctx| {
                    let validator = validator.clone();
                    Box::pin(async move {
                        let input: CellUpdateInput =
                            parse_strict_params_allowing_null(params, CELL_UPDATE_NULLABLE)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_update(&ctx, auth, input, validator.as_ref())
                        )
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("cell_id", IdAccess::Edit)]),
        ActionSpec::with_side_effects(
            "cell_delete",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let roles = Arc::clone(&roles);
                action_handler(move |params, ctx| {
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        let input: CellDeleteInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_delete(auth, input, &roles))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("cell_id", IdAccess::Manage)]),
        ActionSpec::read_only(
            "cell_list",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            action_handler(move |params, ctx| {
                Box::pin(async move {
                    // The wire schema is `with_default_fn(..., () => ({}))`, and
                    // `parse_strict_params` maps absent params (and a direct
                    // `Value::Null` caller) to `{}`, so this decodes to an
                    // empty filter.
                    let input: CellListInput =
                        parse_strict_params_allowing_null(params, CELL_LIST_NULLABLE)?;
                    fuz_db::action_db_call!(ctx, handle_list(ctx.auth.actor(), input))
                })
            }),
        )
        .with_rate_limit(RateLimitClass::Ip)
        // the filters narrow a view-filtered set: `view`, not a kind of their own
        .with_id_access(&[
            ("ids[]", IdAccess::View),
            ("ref", IdAccess::View),
            ("created_by", IdAccess::View),
            ("root_id", IdAccess::View),
            ("parent_id", IdAccess::View),
        ]),
        ActionSpec::with_side_effects(
            "cell_clone",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let validator = validator.clone();
                let authorizer = authorizer.clone();
                action_handler(move |params, ctx| {
                    let validator = validator.clone();
                    let authorizer = authorizer.clone();
                    Box::pin(async move {
                        let input: CellCloneInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_clone(
                                &ctx,
                                auth,
                                input,
                                validator.as_ref(),
                                authorizer.as_ref()
                            )
                        )
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        .with_id_access(&[("source_id", IdAccess::View)]),
    ];
    // Grant / field / member / audit verbs concatenate their own spec sets.
    specs.extend(crate::cell_grant_action_specs::build_cell_grant_spec_set(
        Arc::clone(&roles),
        grant_create_authorizer,
        grant_revoke_authorizer,
    ));
    specs.extend(crate::cell_field_action_specs::build_cell_field_spec_set());
    specs.extend(crate::cell_member_action_specs::build_cell_member_spec_set());
    specs.extend(crate::cell_audit_action_specs::build_cell_audit_spec_set());
    specs
}

#[cfg(test)]
mod tests {
    use fuz_auth::RateLimitClass;

    use fuz_cell::CellVisibility;
    use fuz_cell::cell_access_sql::CellAccess;
    use fuz_cell::cell_schema::CellRow;
    use serde_json::json;
    use uuid::Uuid;

    use super::{
        CELL_KIND_LENGTH_MAX, CELL_PATH_LENGTH_MAX, CellSpecSetOptions, build_cell_spec_set,
        cell_to_value, validate_cell_kind_length, validate_cell_list_ref, validate_cell_path,
        validate_list_limit,
    };

    /// `cell_to_value` answers every `CellJson` key, a null included, with
    /// `updated_by` only at edit and above and `grant_count` only at manage.
    #[test]
    fn cell_to_value_answers_every_key_by_level() {
        let id = Uuid::from_u128(1);
        let author = Uuid::from_u128(2);
        let editor = Uuid::from_u128(3);
        let row = CellRow {
            id,
            data: json!({"label": "x"}),
            kind: None,
            visibility: CellVisibility::Public,
            path: None,
            refs: None,
            parent_id: None,
            root_id: None,
            revision: 4,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: Some("2026-01-02T00:00:00Z".to_owned()),
            deleted_at: None,
            created_by: Some(author),
            updated_by: Some(editor),
            grant_count: 5,
        };
        let wire = |updated_by: serde_json::Value, grant_count: serde_json::Value| {
            json!({
                "id": id,
                "data": {"label": "x"},
                "kind": null,
                "visibility": "public",
                "path": null,
                "refs": null,
                "parent_id": null,
                "root_id": null,
                "revision": 4,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-02T00:00:00Z",
                "deleted_at": null,
                "created_by": author,
                "updated_by": updated_by,
                "grant_count": grant_count,
            })
        };
        for (access, expected) in [
            (CellAccess::Manage, wire(json!(editor), json!(5))),
            (CellAccess::Edit, wire(json!(editor), json!(null))),
            (CellAccess::View, wire(json!(null), json!(null))),
            (CellAccess::None, wire(json!(null), json!(null))),
        ] {
            assert_eq!(cell_to_value(&row, access), expected, "{access:?}");
        }
    }

    #[test]
    fn validate_list_limit_bounds() {
        for ok in [None, Some(1), Some(500)] {
            assert!(
                validate_list_limit(ok, 500, "cell_field_list").is_ok(),
                "{ok:?}"
            );
        }
        for (bad, method) in [
            (Some(0), "cell_field_list"),
            (Some(501), "cell_member_list"),
            (Some(-1), "cell_member_list"),
        ] {
            let error = validate_list_limit(bad, 500, method).unwrap_err();
            assert_eq!(error.code, fuz_http::JsonrpcErrorCode::InvalidParams);
            // the bound and the verb go to the debug log, not the wire
            assert_eq!(error.message, fuz_http::INVALID_PARAMS_MESSAGE, "{bad:?}");
            assert!(error.data.is_none(), "{error:?}");
        }
    }

    /// Every mounted cell method with the rate-limit class its TS twin
    /// declares, in registration order.
    ///
    /// The sources are `auth/cell_action_specs.ts` and its siblings
    /// (`cell_grant_` / `cell_field_` / `cell_member_` / `cell_audit_`). A
    /// `None` row is a spec the twin declares no `rate_limit` on and is as
    /// load-bearing as a `Some` one — the dispatcher consults a bucket only
    /// when a class is declared, so an extra class throttles a method the twin
    /// does not.
    const EXPECTED_RATE_LIMITS: &[(&str, Option<RateLimitClass>)] = &[
        ("cell_create", Some(RateLimitClass::Account)),
        ("cell_get", Some(RateLimitClass::Ip)),
        ("cell_update", Some(RateLimitClass::Mutation)),
        ("cell_delete", Some(RateLimitClass::Mutation)),
        ("cell_list", Some(RateLimitClass::Ip)),
        ("cell_clone", Some(RateLimitClass::Account)),
        ("cell_grant_create", Some(RateLimitClass::Mutation)),
        ("cell_grant_revoke", Some(RateLimitClass::Mutation)),
        ("cell_grant_list", None),
        ("cell_field_set", Some(RateLimitClass::Mutation)),
        ("cell_field_remove", Some(RateLimitClass::Mutation)),
        ("cell_field_list", Some(RateLimitClass::Ip)),
        ("cell_member_insert", Some(RateLimitClass::Mutation)),
        ("cell_member_move", Some(RateLimitClass::Mutation)),
        ("cell_member_remove", Some(RateLimitClass::Mutation)),
        ("cell_member_list", Some(RateLimitClass::Ip)),
        ("cell_audit_list", Some(RateLimitClass::Account)),
    ];

    fn spec_set() -> Vec<fuz_actions::ActionSpec> {
        build_cell_spec_set(CellSpecSetOptions::new(
            std::sync::Arc::new(fuz_auth::RoleRegistry::default()),
            None,
        ))
    }

    #[test]
    fn rate_limit_classes_match_the_ts_twin() {
        let specs = spec_set();
        let actual: Vec<&str> = specs.iter().map(|s| s.method).collect();
        let expected: Vec<&str> = EXPECTED_RATE_LIMITS.iter().map(|(m, _)| *m).collect();
        assert_eq!(
            actual, expected,
            "EXPECTED_RATE_LIMITS must list every cell spec, in registration order"
        );
        for (method, class) in EXPECTED_RATE_LIMITS {
            let spec = specs
                .iter()
                .find(|s| s.method == *method)
                .unwrap_or_else(|| panic!("missing spec: {method}"));
            assert_eq!(spec.rate_limit, *class, "{method}: rate-limit class");
        }
    }

    /// The cell set passes every registry-time invariant, the rate-limit /
    /// account-axis one among them, without a database: a consumer that
    /// mounts it would otherwise learn of a violation only at boot.
    #[test]
    fn the_cell_spec_set_compiles_into_a_registry() {
        let registry = fuz_actions::ActionRegistry::compile(spec_set())
            .unwrap_or_else(|e| panic!("the cell spec set must compile: {e}"));
        assert_eq!(registry.len(), EXPECTED_RATE_LIMITS.len());
    }

    #[test]
    fn validate_cell_kind_length_bounds() {
        assert_eq!(CELL_KIND_LENGTH_MAX, 64);
        assert!(validate_cell_kind_length(&"a".repeat(CELL_KIND_LENGTH_MAX)).is_ok());
        let error = validate_cell_kind_length(&"a".repeat(CELL_KIND_LENGTH_MAX + 1))
            .expect_err("a kind one unit past the cap must be refused");
        assert_eq!(error.code, fuz_http::JsonrpcErrorCode::InvalidParams);
        assert!(error.data.is_none(), "the refusal carries no reason");
        // empty is another check's: `cell_kind_empty` on create, no match on list
        assert!(validate_cell_kind_length("").is_ok());
        // UTF-16 code units, as `String.length` counts: an astral character costs two.
        let astral_at_max = "\u{1F600}".repeat(CELL_KIND_LENGTH_MAX / 2);
        assert_eq!(astral_at_max.encode_utf16().count(), CELL_KIND_LENGTH_MAX);
        assert!(validate_cell_kind_length(&astral_at_max).is_ok());
        assert!(validate_cell_kind_length(&format!("{astral_at_max}a")).is_err());
    }

    #[test]
    fn validate_cell_path_bounds() {
        assert!(validate_cell_path("/map/main").is_ok());
        assert!(validate_cell_path("x").is_ok());
        assert!(validate_cell_path(&"a".repeat(CELL_PATH_LENGTH_MAX)).is_ok());
        // Empty and over-cap are rejected.
        assert!(validate_cell_path("").is_err());
        assert!(validate_cell_path(&"a".repeat(CELL_PATH_LENGTH_MAX + 1)).is_err());
        // Multibyte-but-BMP: `\u{00FC}` is two UTF-8 bytes and one UTF-16
        // code unit, so a full-length run of it is at the bound, not over.
        assert!(validate_cell_path(&"\u{00FC}".repeat(CELL_PATH_LENGTH_MAX)).is_ok());
        // Astral plane: U+1F600 is one `char` but two UTF-16 code units, so
        // the twin's `String.length` counts it twice. Half the bound in emoji
        // is exactly the bound; one more is over.
        let astral_at_max = "\u{1F600}".repeat(CELL_PATH_LENGTH_MAX / 2);
        assert_eq!(astral_at_max.encode_utf16().count(), CELL_PATH_LENGTH_MAX);
        assert!(validate_cell_path(&astral_at_max).is_ok());
        let astral_over = "\u{1F600}".repeat(CELL_PATH_LENGTH_MAX / 2 + 1);
        assert_eq!(astral_over.encode_utf16().count(), CELL_PATH_LENGTH_MAX + 2);
        assert!(validate_cell_path(&astral_over).is_err());
    }

    /// The `ref` filter takes the `FactHashSchema` grammar the twin declares,
    /// so an off-grammar address is `-32602` rather than an equality test
    /// that can never match. The wire key is `ref`; `ref_hash` is the Rust
    /// field name behind serde's rename.
    #[test]
    fn cell_list_ref_takes_the_fact_hash_grammar() {
        let hex = "abcdef0123456789".repeat(4);
        assert!(validate_cell_list_ref(&format!("blake3:{hex}")).is_ok());
        for refused in [
            // Missing prefix, wrong case, wrong algorithm — the three the
            // permissive parser normalizes rather than refusing.
            String::new(),
            hex.clone(),
            format!("blake3:{}", hex.to_uppercase()),
            format!("sha256:{hex}"),
            // Digest length, either side of the bound.
            format!("blake3:{}", "a".repeat(63)),
            format!("blake3:{}", "a".repeat(65)),
            // The shapes a confused client sends: a cell id, and a probe.
            "3f8a1c2e-1234-4abc-9def-0123456789ab".to_owned(),
            "' OR 1=1--".to_owned(),
        ] {
            assert!(validate_cell_list_ref(&refused).is_err(), "{refused}");
        }
    }
}

/// The `CredentialGate` census over the cell verb surface — the `fuz_cell`
/// half of the readable-in-one-place permissive surface (`fuz_auth`'s half is
/// `action_auth::any_credential_surface`).
///
/// The whole set is `Any` today, deliberately: cells are the content primitive,
/// and a consumer's automation writing cells over an API token is the expected
/// shape, not an anomaly. This test exists so that stays a *statement* rather
/// than an omission — and so a narrowing here is visible as the twin-edit it
/// requires (every method below is in the cross-backend action manifest, so
/// changing one without the matching `fuz_app` change fails the parity gate).
#[cfg(test)]
mod any_credential_surface {
    #[test]
    fn every_cell_verb_admits_any_credential() {
        let specs = super::build_cell_spec_set(super::CellSpecSetOptions::new(
            std::sync::Arc::new(fuz_auth::RoleRegistry::default()),
            None,
        ));
        let gated: Vec<&str> = specs
            .iter()
            .filter(|s| !s.auth.credentials.is_any())
            .map(|s| s.method)
            .collect();
        assert!(
            gated.is_empty(),
            "cell verbs are all Any by decision — narrowing {gated:?} needs a paired fuz_app edit \
             or the cross-backend action-manifest parity gate fails",
        );
    }
}
