//! Cell RPC handlers + the self-contained [`build_cell_spec_set`].
//!
//! The generic verbs (`cell_create` / `cell_get` / `cell_update` /
//! `cell_delete` / `cell_find` / `cell_clone`) bound to canonical [`ActionSpec`]s. Consumers
//! concatenate [`build_cell_spec_set`] into their
//! [`fuz_actions::ActionRegistry`] exactly as they do
//! [`fuz_actions::auth_adapter::build_auth_spec_set`].
//!
//! Unlike the auth families (which live below `fuz_actions` and need the
//! `auth_adapter` lift), `fuz_cell_actions` depends on `fuz_actions` directly and
//! builds its own specs — no adapter indirection.
//!
//! [`build_cell_spec_set`] also concatenates the `cell_grant_*`,
//! `cell_field_*`, and `cell_item_*` spec sets, and `cell_get` bundles the
//! forward fields + items (visibility-filtered, truncation-flagged).
//!
//! Cell write handlers emit their audit events in-tx
//! ([`fuz_auth::route_audit_emit`]), atomically with the mutation. The wire
//! contract is the TS `cell_action_specs.ts` schemas.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_actions::action_context::ActionContext;
use fuz_actions::action_spec::ActionSpec;
use fuz_actions::{ActionOutput, ActionOutputHandler, action_handler};
use fuz_auth::{
    AuditEventType, AuditLogInput, AuthSpec, CredentialGate, ERROR_CURSOR_INVALID, IdAccess,
    ROLE_ADMIN, ROLE_GRANT_SCOPE_DESTROYED_REASON, RateLimitClass, RequestActorContext,
    RoleRegistry, emit_scope_teardown_audits, is_valid_fact_hash,
    query_role_grant_revoke_for_scope, query_scope_lock_exclusive,
};
use fuz_db::ActionDb;
use fuz_db::find_page::{
    FindPageCursorGrammar, FindPageDirection, FindPageNaturalPosition, FindPageOutOfRange,
    FindPagePosition,
};
use fuz_db::is_pg_unique_violation;
use fuz_http::{InputShape, JsonrpcError, parse_strict_params, parse_strict_params_allowing_null};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cell_grant_action_specs::{CellGrantCreateAuthorize, CellGrantRevokeAuthorize};
use crate::cell_ref_admission::require_new_refs_held;
use fuz_cell::cell_access_sql::{CellAccess, CellCaller};
use fuz_cell::cell_derived_id::{derive_cell_clone_id, derive_cell_create_id};
use fuz_cell::cell_field_queries::{query_cell_field_find_for_source, query_cell_field_set};
use fuz_cell::cell_grant_queries::query_cell_grants_for_caller_in_cells;
use fuz_cell::cell_grant_schema::CellGrantRow;
use fuz_cell::cell_item_queries::{query_cell_item_find_for_list, query_cell_item_insert};
use fuz_cell::cell_queries::{
    CELL_FIND_LIMIT_DEFAULT, CELL_FIND_LIMIT_MAX, CellCreateQueryInput, CellFindParams,
    CellForCaller, query_cell_access_for_caller, query_cell_bump_revision, query_cell_create,
    query_cell_create_with_id, query_cell_data_bytes, query_cell_delete, query_cell_exists,
    query_cell_find, query_cell_for_caller, query_cell_get, query_cell_id_by_path,
    query_cell_load_many_in_order, query_cell_load_many_within, query_cell_lock_for_grant,
    query_cell_lock_for_write, query_cell_update,
};
use fuz_cell::cell_schema::{
    CELL_FIND_CURSOR_GRAMMAR, CellCloneInput, CellCreateInput, CellData, CellDeleteInput,
    CellFindInput, CellFindOrderBy, CellFindOutput, CellGetInput, CellJson, CellRow,
    CellUpdateInput, CellVisibility, cell_find_order_tag, to_cell_json,
};
use fuz_cell::error::CellError;
use fuz_cell::json_text::JsonText;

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
///   **post-merge** data, for the root and every cloned item cell.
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
/// own writes with no second pool checkout. Run generic query functions over it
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

/// Cell id/path did not resolve, or the caller lacks the level the verb needs
/// (IDOR mask).
pub const ERROR_CELL_NOT_FOUND: &str = "cell_not_found";
/// Non-admin caller supplied a `path` write.
pub const ERROR_CELL_PATH_ADMIN_ONLY: &str = "cell_path_admin_only";
/// A `path` write collided with an existing active cell's path.
pub const ERROR_CELL_PATH_TAKEN: &str = "cell_path_taken";
/// A content write's `expected_revision` isn't the revision of the cell it
/// writes.
///
/// A **409** `conflict`, with nothing written. `data.current_revision` says
/// where the cell is. A caller who can't edit the cell gets the **404** mask
/// instead.
pub const ERROR_CELL_REVISION_CONFLICT: &str = "cell_revision_conflict";
/// The `nonce` of a `cell_create` or `cell_clone` already made a cell, which has
/// since been deleted or which the caller can no longer view.
///
/// A **409** `conflict`, with nothing written, that doesn't say which of the two
/// it is.
pub const ERROR_CELL_NONCE_SPENT: &str = "cell_nonce_spent";
/// Non-manage-tier caller tried to change `cell.visibility`.
pub const ERROR_CELL_VISIBILITY_MANAGE_ONLY: &str = "cell_visibility_manage_only";
/// `cell_get` input lacked both `id` and `path`.
pub const ERROR_CELL_GET_REQUIRES_ID_OR_PATH: &str = "cell_get_requires_id_or_path";
/// A `cell_find` caller with no acting actor — unauthenticated, or
/// account-grain (an account with several actors naming none in `acting`) —
/// passed a `created_by` filter.
pub const ERROR_CELL_FIND_CREATED_BY_REQUIRES_AUTH: &str = "cell_find_created_by_requires_auth";
/// A `cell_find` caller with no acting actor passed `shared_with: 'me'`.
pub const ERROR_CELL_FIND_SHARED_WITH_REQUIRES_AUTH: &str = "cell_find_shared_with_requires_auth";
/// `cell_find` was given `ids` beside `limit`, `cursor`, `order_by` or
/// `order_direction`.
///
/// An `ids` batch is never paged: it answers every live cell it names that
/// the caller may view, up to `CELL_FIND_LIMIT_MAX` ids, with `next_cursor:
/// null`, so a page field beside it is refused.
pub const ERROR_CELL_FIND_IDS_UNPAGED: &str = "cell_find_ids_unpaged";
/// The cells an `ids` batch names hold more than [`CELL_FIND_DATA_BYTES_MAX`]
/// of `data`.
///
/// A **400**. Ask for fewer ids. Only cells the caller may view are counted.
pub const ERROR_CELL_FIND_IDS_TOO_LARGE: &str = "cell_find_ids_too_large";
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
/// A **400**. Past [`CELL_RELATIONS_BUNDLE_LIMIT`] fields or items, or
/// [`CELL_CLONE_DATA_BYTES_MAX`] of `data`, the patched root's included, or when a
/// cell it would write holds more JSON tokens than one request may
/// ([`fuz_http::MAX_JSON_TOKENS`]). Only what the caller may view is counted, so
/// the answer says nothing of hidden items.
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

/// `cell_find` keys whose TS twin is `optional(nullable(…))`: a `null`
/// `cursor` is the first page, as an absent one is.
const CELL_FIND_NULLABLE: &[&str] = &["cursor"];

/// Upper bound on `cell.path` length (mirrors the TS `CellPath` brand:
/// `.min(1).max(256)`). The cell layer imposes no path *grammar* — only
/// non-empty + a sane ceiling.
pub const CELL_PATH_LENGTH_MAX: usize = 256;

/// Upper bound on a wire `kind`, in UTF-16 code units.
///
/// Applies on `cell_create` and to the `cell_find` filter (mirrors the TS
/// `CELL_KIND_LENGTH_MAX`). The cell layer imposes no `kind` *grammar*; the
/// tag is copied into the audit rows of `cell_create`, `cell_update`,
/// `cell_delete` and `cell_clone`, so it is bounded where it enters. The same
/// value as `fuz_cell`'s `CELL_FIELD_NAME_LENGTH_MAX`.
pub const CELL_KIND_LENGTH_MAX: usize = 64;

/// Cap on the forward fields / items bundled into a `cell_get` response
/// (mirrors the TS `CELL_RELATIONS_BUNDLE_LIMIT`), counting the edges the
/// caller may view.
///
/// Beyond it the relation is `*_truncated: true` and the client paginates
/// via the explicit `cell_field_find` / `cell_item_find` verbs. A hidden edge
/// neither takes a slot nor counts.
///
/// Also the most fields, and the most items, one `cell_clone` copies; past it
/// the clone is [`ERROR_CELL_CLONE_TOO_LARGE`].
pub const CELL_RELATIONS_BUNDLE_LIMIT: i64 = 500;

/// Bound on the `data` one `cell_clone` writes: the new root's, its patch
/// merged, and in a deep clone each item cell, in bytes of jsonb text
/// (mirrors the TS `CELL_CLONE_DATA_BYTES_MAX`).
///
/// About a request body ([`fuz_http::DEFAULT_BODY_LIMIT_BYTES`]), so a clone,
/// which spends the same budget as a create, can't write many times what a
/// create can, nor grow a cell one patch at a time. jsonb text can exceed the
/// body a cell was written from, so a cell near the limit may not clone. Past
/// it the clone is [`ERROR_CELL_CLONE_TOO_LARGE`].
pub const CELL_CLONE_DATA_BYTES_MAX: i64 = 1024 * 1024;

/// The most `data` one page of cells holds, in bytes of jsonb text (mirrors
/// the TS `CELL_FIND_DATA_BYTES_MAX`).
///
/// A page's first cell is always given, so a larger one is a page of its own.
pub const CELL_FIND_DATA_BYTES_MAX: i64 = 2 * 1024 * 1024;

/// Cap on a `cell_field_find` / `cell_item_find` page, forward and reverse
/// alike (mirrors the TS `CELL_RELATION_FIND_LIMIT_MAX`).
pub const CELL_RELATION_FIND_LIMIT_MAX: i64 = 500;

/// The page size a `cell_field_find` / `cell_item_find` call omitting `limit` gets.
///
/// Forward and reverse alike (mirrors the TS
/// `CELL_RELATION_FIND_LIMIT_DEFAULT`). Both finds are public reads, so an
/// omitted limit never means unbounded.
pub const CELL_RELATION_FIND_LIMIT_DEFAULT: i64 = 50;

/// Error reason: a relation find asked `with_cells` beside a `limit` past
/// `CELL_FIND_LIMIT_MAX`.
///
/// Its cells are at most one `cell_find` `ids` batch's worth, the most cells a
/// read answers at once (mirrors the TS
/// `ERROR_CELL_RELATION_FIND_WITH_CELLS_LIMIT`).
pub const ERROR_CELL_RELATION_FIND_WITH_CELLS_LIMIT: &str = "cell_relation_find_with_cells_limit";

// -- Small shared helpers ---------------------------------------------------

/// The shared `cell_not_found` 404 (IDOR mask — miss and unauthorized
/// share one shape).
pub(crate) fn cell_not_found() -> JsonrpcError {
    fuz_http::not_found("cell", Some(ERROR_CELL_NOT_FOUND))
}

/// Refuse `with_cells` beside a `limit` past `CELL_FIND_LIMIT_MAX`
/// ([`ERROR_CELL_RELATION_FIND_WITH_CELLS_LIMIT`]): a cells answer is one cell
/// read's worth at most, as an `ids` batch is. Twin of the TS relation find
/// handlers' check, after their endpoint check.
pub(crate) fn validate_with_cells_limit(
    with_cells: Option<bool>,
    limit: Option<i64>,
    method: &str,
) -> Result<(), JsonrpcError> {
    if with_cells == Some(true) && limit.is_some_and(|n| n > CELL_FIND_LIMIT_MAX) {
        return Err(fuz_http::invalid_params(
            &format!("{method} with_cells pages at most cell_find's cap"),
            Some(ERROR_CELL_RELATION_FIND_WITH_CELLS_LIMIT),
        ));
    }
    Ok(())
}

/// Validate an optional `limit` (`1..=max` when present) for the find
/// verb `method` — the relation finds, `cell_find` and `cell_audit_find` — the twin of its
/// `pipe(number, integer, min_value(1), max_value(max))`.
pub(crate) fn validate_find_limit(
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
        .map_err(map_cell_error)?;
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
/// endpoints of `cell_field_find` / `cell_item_find`, whose specs are
/// `optional_identity`. Not every `optional_identity` read routes here:
/// `cell_get` reads the level itself, for its `can_edit` / `can_grant` flags,
/// and `cell_find` has no per-id gate at all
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
/// The manage tier — `cell_delete` and the `cell_grant_create` / `cell_grant_find` ACL surfaces. Manage is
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

/// Gate the caller on edit of the cell a write targets, lock it, gate again and
/// hold its `revision` to the one the caller expects: what every content write
/// (`cell_update`, a field or item write) runs before it decides anything else.
/// Returns the locked row and the level read under the lock, which every later
/// decision of the write reads.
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
/// Last the locked row's `revision` against `expected_revision`, when the
/// caller gave one: any other is [`ERROR_CELL_REVISION_CONFLICT`]. After the
/// level, so a caller who can't edit the cell gets the 404, never a 409.
///
/// A grant change locks the row too ([`lock_cell_for_grant_change`]), so one
/// that starts after the level read waits for the write's commit.
pub(crate) async fn lock_editable_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
    expected_revision: Option<i32>,
) -> Result<CellForCaller, JsonrpcError> {
    let gate = query_cell_access_for_caller(client, Some(auth), cell_id)
        .await
        .map_err(map_cell_error)?;
    if !gate.is_some_and(CellAccess::edits) {
        return Err(cell_not_found());
    }
    let cell = query_cell_lock_for_write(client, cell_id)
        .await
        .map_err(map_cell_error)?
        .ok_or_else(cell_not_found)?;
    let access = query_cell_access_for_caller(client, Some(auth), cell.id)
        .await
        .map_err(map_cell_error)?;
    let Some(access) = access.filter(|access| access.edits()) else {
        return Err(cell_not_found());
    };
    if expected_revision.is_some_and(|expected| expected != cell.revision) {
        return Err(
            fuz_http::conflict("cell has changed since expected_revision", None).with_data(json!({
                "reason": ERROR_CELL_REVISION_CONFLICT,
                "current_revision": cell.revision,
            })),
        );
    }
    Ok(CellForCaller { cell, access })
}

/// Gate the caller on view of the far end a write links to
/// (`cell_field_set`'s `target`, `cell_item_insert`'s item cell), after the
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
        .map_err(map_cell_error)?;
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
        .map_err(map_cell_error)?
    else {
        return Ok(None);
    };
    let access = query_cell_access_for_caller(client, Some(auth), cell.id)
        .await
        .map_err(map_cell_error)?;
    Ok(access.map(|access| CellLockedForGrant {
        id: cell.id,
        created_by: cell.created_by,
        access,
    }))
}

/// Move a cell's `revision` on by one, and stamp its `updated_at` and the
/// caller's actor as its `updated_by`, after a content write made through a
/// sibling table (a field on the cell, an item of it). Returns the revision the
/// write left the cell at. A cell deleted since its lock can't be — the lock
/// holds — so a miss is the 404 mask.
pub(crate) async fn bump_cell_revision<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<i32, JsonrpcError> {
    query_cell_bump_revision(client, cell_id, auth.actor.id)
        .await
        .map_err(map_cell_error)?
        .ok_or_else(cell_not_found)
}

/// Emit a cell-domain success row for the caller, in-tx
/// ([`fuz_auth::route_audit_emit`]). Shared by the grant / field / item
/// handlers too; `metadata` is the per-event envelope (IDs). `db` must be the
/// handler's tx client so the audit row commits with the state row.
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

/// Map a [`CellError`] to a JSON-RPC error, logged with its cause: an opaque
/// internal error, or `db_unavailable` for a timed-out or deadlocked statement.
/// A write that can set `cell.path` maps through [`map_cell_path_write_error`].
pub(crate) fn map_cell_error(err: CellError) -> JsonrpcError {
    match err {
        CellError::Db(e) => fuz_http::internal_error_with_source("cell query failed", &e),
        decode @ (CellError::Decode(_) | CellError::DecodeJson { .. }) => {
            fuz_http::internal_error_with_source("cell row decode failed", &decode)
        }
    }
}

/// [`map_cell_error`] for a write that can set `cell.path`. When this call sets
/// one (`path_write`), a unique violation is the `idx_cell_path_unique`
/// collision → `conflict` (409). With a `nonce`, the cell that has the path can be
/// the request's own, made by a copy of it in flight at once: a resend answers
/// that cell.
fn map_cell_path_write_error(err: CellError, path_write: bool) -> JsonrpcError {
    match err {
        CellError::Db(e) if path_write && is_pg_unique_violation(&e) => {
            fuz_http::conflict("cell.path is already taken", Some(ERROR_CELL_PATH_TAKEN))
        }
        err => map_cell_error(err),
    }
}

/// Whether a `cell_create` or `cell_clone` is a repeat: some cell has the id its
/// `nonce` derives, a deleted one included.
///
/// Ask before every other check of the handler but the input's grammar, and
/// answer a repeat with [`answer_repeat`]. The checks decide whether a cell may
/// be made. Asked again on a resend they could refuse one that was made (its
/// parent hidden since, a role lost), and the client would believe that it
/// wasn't.
///
/// A `false` can be out of date by the time the row is written, so the insert is
/// [`query_cell_create_with_id`], and its `None` is a repeat too.
async fn cell_nonce_is_used<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<bool, JsonrpcError> {
    query_cell_exists(client, id).await.map_err(map_cell_error)
}

/// What a repeat of a `nonce` answers, on a create and on a clone: the cell as
/// any reader of it would read it now, at the caller's level.
///
/// A miss isn't the [`cell_not_found`] 404, which on a create or a clone says
/// that nothing was made. The id takes in the caller's actor, so the 409 tells
/// them of no cell but one they made.
async fn answer_repeat<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    id: Uuid,
) -> Result<Value, JsonrpcError> {
    let read = query_cell_for_caller(client, Some(auth), id)
        .await
        .map_err(map_cell_error)?
        .filter(|read| read.access != CellAccess::None)
        .ok_or_else(|| {
            fuz_http::conflict("cell nonce is already used", Some(ERROR_CELL_NONCE_SPENT))
        })?;
    Ok(json!({ "cell": to_cell_json(read.cell, read.access), "created": false }))
}

/// What [`insert_cell`] did.
enum CellInsert {
    /// It wrote the row.
    Made(Box<CellRow>),
    /// It wrote nothing: a cell has the derived id, carried here.
    Taken(Uuid),
}

/// Insert the cell, under `derived_id` where its request had a `nonce`.
async fn insert_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    derived_id: Option<Uuid>,
    row: CellCreateQueryInput<'_>,
) -> Result<CellInsert, CellError> {
    let Some(id) = derived_id else {
        let row = query_cell_create(client, row).await?;
        return Ok(CellInsert::Made(Box::new(row)));
    };
    let row = query_cell_create_with_id(client, id, row).await?;
    Ok(row.map_or(CellInsert::Taken(id), |row| CellInsert::Made(Box::new(row))))
}

/// Reject a `path` write outside `[1, CELL_PATH_LENGTH_MAX]` characters
/// (mirrors the TS `CellPath` brand). The input structs decode a path as a
/// plain `String`, so the handler enforces the length through this. The count
/// is UTF-16 code units, which is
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

/// Reject a `cell_find` `ref` filter that isn't a wire fact hash (mirrors the
/// TS `FactHashSchema`). The wire key is `ref` — `ref_hash` is the Rust field
/// name behind serde's rename — so the message names `ref`. Refusing here
/// rather than running the filter keeps an off-grammar address from reading
/// as an honest empty page on one spine and `invalid_params` on the other.
fn validate_cell_find_ref(ref_hash: &str) -> Result<(), JsonrpcError> {
    if !is_valid_fact_hash(ref_hash) {
        return Err(fuz_http::invalid_input_params(
            "cell_find ref must be a blake3 fact hash",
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
    // Schema-level on the twin, so both answer ahead of every handler check.
    if let Some(kind) = &input.kind {
        fuz_http::require_text_len(kind, CELL_KIND_LENGTH_MAX, "kind")?;
    }
    if let Some(path) = &input.path {
        validate_cell_path(path)?;
    }
    // Before every check below: they decide whether a cell may be made.
    let derived_id = input
        .nonce
        .map(|nonce| derive_cell_create_id(auth.actor.id, nonce));
    if let Some(id) = derived_id
        && cell_nonce_is_used(client, id).await?
    {
        return answer_repeat(client, auth, id).await;
    }
    // Setting a `path` is admin-only.
    let path_write = input.path.is_some();
    if path_write && !auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(fuz_http::forbidden(
            "cell.path is admin-only",
            Some(ERROR_CELL_PATH_ADMIN_ONLY),
        ));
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
    // root), so an authorizer never sees a root id it can't read. The reads
    // take no lock, so a delete of either that commits after them isn't
    // caught.
    let (root_id, parent_kind) = if let Some(parent_id) = input.parent_id {
        let parent = require_viewable_cell(client, auth, parent_id).await?.cell;
        let rid = parent.root_id.unwrap_or(parent.id);
        if rid != parent.id {
            query_cell_get(client, rid)
                .await
                .map_err(map_cell_error)?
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
    let inserted = insert_cell(
        client,
        derived_id,
        CellCreateQueryInput {
            data: input.data.as_value(),
            kind: input.kind.as_deref(),
            visibility: input.visibility,
            path: input.path.as_deref(),
            parent_id: input.parent_id,
            root_id,
            created_by: Some(auth.actor.id),
        },
    )
    .await
    .map_err(|e| map_cell_path_write_error(e, path_write))?;
    let row = match inserted {
        CellInsert::Made(row) => *row,
        // a request with the same nonce was in flight beside this one, and won
        CellInsert::Taken(id) => return answer_repeat(client, auth, id).await,
    };
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellCreate,
        cell_mutation_metadata(&row),
    )
    .await?;
    // the creator owns the cell it made
    Ok(json!({ "cell": to_cell_json(row, CellAccess::Manage), "created": true }))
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
            .map_err(map_cell_error)?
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
            .map_err(map_cell_error)?,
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
    let raw_fields = query_cell_field_find_for_source(
        client,
        &caller,
        row.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(map_cell_error)?;
    let raw_items = query_cell_item_find_for_list(
        client,
        &caller,
        row.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(map_cell_error)?;
    let cap = usize::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap_or(usize::MAX);
    let fields_truncated = raw_fields.len() > cap;
    let items_truncated = raw_items.len() > cap;
    let fields: Vec<Value> = raw_fields[..raw_fields.len().min(cap)]
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|e| fuz_http::internal_error_with_source("cell field serialize failed", &e))?;
    let items: Vec<Value> = raw_items[..raw_items.len().min(cap)]
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|e| fuz_http::internal_error_with_source("cell item serialize failed", &e))?;
    Ok(json!({
        "cell": to_cell_json(row, access),
        "fields": fields,
        "fields_truncated": fields_truncated,
        "items": items,
        "items_truncated": items_truncated,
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
    // mask), and hold the row's revision to the one the caller expects. Every
    // check below reads the locked row and that level.
    let CellForCaller {
        cell: locked,
        access,
    } = lock_editable_cell(client, auth, input.cell_id, input.expected_revision).await?;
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
    // These run after the 404 mask (`lock_editable_cell`), so a caller who
    // can't edit the cell gets the answer a missing cell gives: a `kind` inside
    // `data` is rejected (kind is the immutable top-level column), then the
    // per-kind data validator against the locked row's kind.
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
    // A patch of `visibility` alone, or of nothing, is no content write, so it
    // leaves the last writer.
    let content_write = data.is_some() || path_provided;
    let updated = query_cell_update(
        client,
        input.cell_id,
        data,
        input.visibility,
        path_arg,
        content_write.then_some(Some(auth.actor.id)),
    )
    .await
    .map_err(|e| map_cell_path_write_error(e, path_value_write))?;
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
    Ok(json!({ "cell": to_cell_json(updated, access) }))
}

async fn handle_delete<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellDeleteInput,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    require_manageable_cell(client, auth, input.cell_id).await?;
    // The cell may be a scope (`CellScopeExists`): take its scope lock
    // exclusive before the row, so a grant, an assign or an accept at it either
    // commits first or waits and reads it deleted. After the gate, so a
    // refused caller holds no lock; the read above locks no row.
    query_scope_lock_exclusive(client, input.cell_id)
        .await
        .map_err(|e| map_cell_error(e.into()))?;
    // Then the cell's row, before the teardown's grant rows: a content write
    // holds the row and then share-locks its role grants before its commit,
    // so a teardown that took those grants first would wait on the row and
    // deadlock with it. The audit row is written from this read: a content
    // write can commit between the gate's read and the lock. A miss raced
    // another deleter.
    let locked = query_cell_lock_for_write(client, input.cell_id)
        .await
        .map_err(map_cell_error)?
        .ok_or_else(cell_not_found)?;
    // A cell of a registered scope kind's cell kind is a scope: its delete is
    // the scope's teardown, every unrevoked grant at it revoked and every
    // pending offer superseded, in this transaction (the lock above is
    // re-entrant). A miss below throws, rolling it back.
    let teardown = match locked.kind.as_deref() {
        Some(kind) if roles.cell_kind_is_scope(kind) => Some(
            query_role_grant_revoke_for_scope(
                client,
                input.cell_id,
                Some(auth.actor.id),
                Some(ROLE_GRANT_SCOPE_DESTROYED_REASON),
            )
            .await
            .map_err(|e| map_cell_error(e.into()))?,
        ),
        _ => None,
    };
    let deleted = query_cell_delete(client, input.cell_id)
        .await
        .map_err(map_cell_error)?;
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
        cell_mutation_metadata(&locked),
    )
    .await?;
    Ok(json!({ "ok": true, "deleted": true }))
}

/// About how many bytes `cell` renders to, for its answer's
/// [`ActionOutput::with_size_hint`].
///
/// `data` counts as its text, more than the JSON written where jsonb spells a
/// number out in full. `refs` repeats the hashes `data` holds, so it can be as
/// long again.
fn cell_size_hint(cell: &CellRow<JsonText>) -> usize {
    // the keys, ids, stamps and nulls
    const REST: usize = 640;
    let refs = cell.refs.iter().flatten().map(|r| r.len() + 3);
    REST + cell.data.as_str().len() + refs.sum::<usize>()
}

/// What [`far_end_cells`] answers.
pub(crate) struct FarEndCells {
    /// The cells, `None` when the find didn't ask for them.
    pub(crate) cells: Option<Vec<CellJson<JsonText>>>,
    /// How many edges to build the page with (`to_find_page_natural`).
    pub(crate) page_size: usize,
    /// About how many bytes the cells render to.
    pub(crate) size_hint: usize,
}

/// The far-end cells of a relation find's page (`with_cells`), and how many
/// edges the page keeps so that every one of them has its cell.
///
/// `far_ends` are the far ends of the edges read, in the page's order, which
/// may run past `page_size`. Each cell comes once, in the order the edges
/// first name it, projected for the caller ([`to_cell_json`]). One deleted, or
/// hidden from the caller, is left out, though the page's edges may still name
/// it. The page ends before the first edge whose cell would take the cells'
/// `data` past [`CELL_FIND_DATA_BYTES_MAX`], and keeps at least one edge.
/// Twin of the TS `query_far_end_cells_json`.
pub(crate) async fn far_end_cells<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    caller: &CellCaller<'_>,
    with_cells: Option<bool>,
    far_ends: Vec<Uuid>,
    page_size: usize,
) -> Result<FarEndCells, JsonrpcError> {
    if with_cells != Some(true) {
        return Ok(FarEndCells {
            cells: None,
            page_size,
            size_hint: 0,
        });
    }
    let far_ends = &far_ends[..far_ends.len().min(page_size)];
    let loaded = query_cell_load_many_in_order(client, caller, far_ends, CELL_FIND_DATA_BYTES_MAX)
        .await
        .map_err(map_cell_error)?;
    // an edge before it names the first cell loaded, so the cut is never 0
    let cut = loaded
        .last()
        .and_then(|row| row.page_next_id)
        .and_then(|next_id| far_ends.iter().position(|id| *id == next_id));
    let size_hint = loaded.iter().map(|row| cell_size_hint(&row.cell)).sum();
    let cells = loaded
        .into_iter()
        .map(|row| to_cell_json(row.cell, row.access))
        .collect();
    Ok(FarEndCells {
        cells: Some(cells),
        page_size: cut.unwrap_or(page_size),
        size_hint,
    })
}

/// Read a relation find's cursor (`cell_item_find`, `cell_field_find`): a
/// string of either direction's grammar, under its field's declared reason
/// (`cursor_invalid`) as the twin's schema holds it, `None` when absent or
/// `null` — then held to the request's direction, `forward`'s grammar, after
/// the exactly-one check the twin's handler runs between the two
/// ([`relation_find_cursor_in_direction`]).
pub(crate) fn parse_relation_find_cursor(
    cursor: Option<&Value>,
    method: &str,
    grammars: [&FindPageCursorGrammar; 2],
) -> Result<Option<(&'static str, FindPageNaturalPosition)>, JsonrpcError> {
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

/// A relation find cursor's position in the request's direction: a cursor
/// minted in the other names a tag `grammar` doesn't, and is refused
/// (`cursor_invalid`).
pub(crate) fn relation_find_cursor_in_direction(
    cursor: Option<(&'static str, FindPageNaturalPosition)>,
    method: &str,
    grammar: &FindPageCursorGrammar,
) -> Result<Option<FindPageNaturalPosition>, JsonrpcError> {
    match cursor {
        None => Ok(None),
        Some((tag, position)) if grammar.tags.contains(&tag) => Ok(Some(position)),
        Some(_) => Err(fuz_http::invalid_params(
            &format!("{method} cursor names another direction"),
            Some(ERROR_CURSOR_INVALID),
        )),
    }
}

/// Read a `cell_find` cursor's grammar: a string of
/// [`CELL_FIND_CURSOR_GRAMMAR`], with its tag. The twin's `CellFindCursor`,
/// which its schema checks ahead of the handler.
fn parse_cell_find_cursor(cursor: &Value) -> Option<(&'static str, FindPagePosition)> {
    CELL_FIND_CURSOR_GRAMMAR.parse(cursor.as_str()?)
}

async fn handle_find<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellFindInput,
) -> Result<ActionOutput, JsonrpcError> {
    if let Some(ref_hash) = &input.ref_hash {
        validate_cell_find_ref(ref_hash)?;
    }
    if let Some(kind) = &input.kind {
        fuz_http::require_text_len(kind, CELL_KIND_LENGTH_MAX, "kind")?;
    }
    // The prefix filter is a `CellPath` on the twin, so it carries the same
    // grammar as a path write or a path lookup: an empty or over-long prefix
    // is refused.
    if let Some(prefix) = &input.path_prefix {
        validate_cell_path(prefix)?;
    }
    // Bound the batch-read set so a caller can't widen `id = ANY(...)`
    // past the page cap (mirrors the TS `ids.max(CELL_FIND_LIMIT_MAX)`).
    if input
        .ids
        .as_ref()
        .is_some_and(|ids| i64::try_from(ids.len()).map_or(true, |n| n > CELL_FIND_LIMIT_MAX))
    {
        return Err(fuz_http::invalid_input_params(
            "cell_find ids exceeds the maximum page size",
            None,
        ));
    }
    // An out-of-range page is refused, not clamped — the bounds of the TS
    // twin's `limit` (an integer in `[1, CELL_FIND_LIMIT_MAX]`), which carry
    // no reason. Every schema-twin check sits above the handler's reasoned
    // checks below: the twin's schema refuses before its handler runs.
    validate_find_limit(input.limit, CELL_FIND_LIMIT_MAX, "cell_find")?;
    // The remaining value grammar the twin's schema holds — `shared_with` is
    // `literal('me')`, `order_by` / `order_direction` are `literals` — refused
    // here too, still ahead of the handler's checks and with no reason.
    if let Some(sw) = input.shared_with.as_deref()
        && sw != "me"
    {
        return Err(fuz_http::invalid_input_params(
            "cell_find shared_with must be \"me\"",
            None,
        ));
    }
    let order_by = match input.order_by.as_deref() {
        None | Some("created_at") => CellFindOrderBy::CreatedAt,
        Some("updated_at") => CellFindOrderBy::UpdatedAt,
        Some(_) => {
            return Err(fuz_http::invalid_input_params(
                "cell_find order_by must be created_at or updated_at",
                None,
            ));
        }
    };
    let order_direction = match input.order_direction.as_deref() {
        None | Some("desc") => FindPageDirection::Desc,
        Some("asc") => FindPageDirection::Asc,
        Some(_) => {
            return Err(fuz_http::invalid_input_params(
                "cell_find order_direction must be asc or desc",
                None,
            ));
        }
    };
    // The cursor's grammar, under its field's declared reason, as the twin's
    // schema holds it: a cursor naming one of the find's tags. Last of the
    // schema-twin checks, as `cursor` is the twin's last field (`acting`,
    // before it there, is decoded before any of this): the twin names the
    // first issue's reason, so `cursor_invalid` answers only a request whose
    // other fields pass.
    let cursor = match &input.cursor {
        None => None,
        Some(cursor) => Some(parse_cell_find_cursor(cursor).ok_or_else(|| {
            fuz_http::invalid_input_params(
                "cell_find cursor is malformed",
                Some(ERROR_CURSOR_INVALID),
            )
        })?),
    };
    // An `ids` batch is never paged: a `limit` or `cursor` beside it would cut
    // the batch short with nothing saying so. A `null` cursor is the first
    // page.
    let ids_batch = input.ids.is_some();
    if ids_batch
        && (input.limit.is_some()
            || cursor.is_some()
            || input.order_by.is_some()
            || input.order_direction.is_some())
    {
        return Err(fuz_http::invalid_params(
            "cell_find ids is not paged",
            Some(ERROR_CELL_FIND_IDS_UNPAGED),
        ));
    }
    // A caller with no acting actor — unauthenticated, or account-grain (an
    // account with several actors naming none), which `ctx.auth.actor()`
    // answers as `None` — is the anonymous caller. `created_by` from one is a
    // soft actor-id enumeration probe, and `shared_with: 'me'` resolves to
    // the acting actor's grants, so both need an actor.
    if auth.is_none() && input.created_by.is_some() {
        return Err(fuz_http::invalid_params(
            "cell_find created_by requires authentication",
            Some(ERROR_CELL_FIND_CREATED_BY_REQUIRES_AUTH),
        ));
    }
    if auth.is_none() && input.shared_with.is_some() {
        return Err(fuz_http::invalid_params(
            "cell_find shared_with requires authentication",
            Some(ERROR_CELL_FIND_SHARED_WITH_REQUIRES_AUTH),
        ));
    }
    // A cursor is a position in the order that minted it, named by its tag:
    // under another order it is no position, and refused.
    let order_tag = cell_find_order_tag(order_by, order_direction);
    let after = match cursor {
        None => None,
        Some((tag, position)) if tag == order_tag => Some(position),
        Some(_) => {
            return Err(fuz_http::invalid_params(
                "cell_find cursor names another order",
                Some(ERROR_CURSOR_INVALID),
            ));
        }
    };
    let shared_with_caller_only = input.shared_with.is_some();
    // The caller the visibility predicate binds — anonymous when there is
    // no acting actor, so the public arm alone admits.
    let caller = CellCaller::new(auth);
    // A batch names at most `CELL_FIND_LIMIT_MAX` ids, so the limit never cuts
    // one. The byte bound can, and then it is refused below.
    let limit = if ids_batch {
        CELL_FIND_LIMIT_MAX
    } else {
        input.limit.unwrap_or(CELL_FIND_LIMIT_DEFAULT)
    };
    let params = CellFindParams {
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
        data_bytes_max: CELL_FIND_DATA_BYTES_MAX,
        after,
    };
    let mut rows = query_cell_find(client, &params)
        .await
        .map_err(map_cell_error)?;
    rows.truncate(usize::try_from(limit).unwrap_or(0));
    // The last row kept names the one after it when the limit or the byte
    // bound ended the page. The row count can't say: the bound can fall right
    // at `limit`.
    let more = rows.last().filter(|row| row.page_next_id.is_some());
    if ids_batch && more.is_some() {
        return Err(fuz_http::invalid_params(
            "cell_find ids names too much data for one answer",
            Some(ERROR_CELL_FIND_IDS_TOO_LARGE),
        ));
    }
    let next_cursor = more
        .map(|row| {
            let position = &row.position;
            position.encode(order_tag).ok_or_else(|| {
                fuz_http::internal_error_with_source(
                    "cell_find page",
                    &FindPageOutOfRange {
                        micros: position.micros,
                    },
                )
            })
        })
        .transpose()?;
    // On the `shared_with: 'me'` path, enrich with the caller's own admit
    // grants per cell so the UI can label each shared row. Omitted on every
    // other path (matches the optional `cell_grants` key in the TS output).
    let mut cell_grants = None;
    if shared_with_caller_only && !rows.is_empty() && auth.is_some() {
        let cell_ids: Vec<Uuid> = rows.iter().map(|row| row.cell.id).collect();
        let grants: &mut BTreeMap<Uuid, Vec<CellGrantRow>> = cell_grants.insert(BTreeMap::new());
        for g in query_cell_grants_for_caller_in_cells(client, &cell_ids, &params.caller)
            .await
            .map_err(map_cell_error)?
        {
            grants.entry(g.cell_id).or_default().push(g);
        }
    }
    let size_hint = rows.iter().map(|row| cell_size_hint(&row.cell)).sum();
    let rows = rows
        .into_iter()
        .map(|row| to_cell_json(row.cell, row.access))
        .collect();
    Ok(ActionOutput::serialize(CellFindOutput {
        rows,
        next_cursor,
        cell_grants,
    })
    .with_size_hint(size_hint))
}

/// Shallow-merge `patch` over `source_data` (patch-last). `kind` is not
/// in `data` — it is the top-level `cell.kind` column, copied verbatim from the
/// source by [`cloned_cell_input`] (a clone can't re-kind) — so the only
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

/// Gate one cell a clone writes: its `source`, stored with `data` (the source's,
/// with the root's patch merged).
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
/// ref the root's patch adds needs possession.
async fn admit_cloned_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    db: &ActionDb<'_>,
    source: &CellRow,
    data: &Value,
    auth: &RequestActorContext,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellCreateAuthorize>>,
) -> Result<(), JsonrpcError> {
    // Per-kind data-shape validation on the POST-merge data (matches TS,
    // which validates the merged clone payload). Covers the patched root and
    // verbatim-cloned item cells alike.
    if let Some(validate) = validator {
        validate(source.kind.as_deref(), data)?;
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
    require_new_refs_held(client, auth, source.refs.as_deref(), data).await
}

/// What a clone of `source` stores: `data`, the source's `kind` (copied
/// verbatim — a clone can't re-kind) and the caller as its owner.
///
/// It has no `path` (admin-only paths can't auto-clone), and no parent, since the
/// directory-tree columns aren't inherited. It is private, whatever the source's
/// `visibility`: the caller opens a copy with a `cell_update`.
fn cloned_cell_input<'a>(
    source: &'a CellRow,
    data: &'a Value,
    auth: &RequestActorContext,
) -> CellCreateQueryInput<'a> {
    CellCreateQueryInput {
        kind: source.kind.as_deref(),
        visibility: Some(CellVisibility::Private),
        created_by: Some(auth.actor.id),
        ..CellCreateQueryInput::new(data)
    }
}

/// Whether a clone may write a cell of this `data`: one of no more JSON tokens
/// than a request may hold, which is what a cell written in one costs to read.
///
/// A cell grown a patch at a time would pass the byte bound and still cost
/// many times that.
fn clone_data_tokens_fit(data: &str) -> bool {
    fuz_http::count_json_tokens(data.as_bytes()).is_some()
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
    // Before every check below: they decide whether a clone may be made.
    let derived_id = input
        .nonce
        .map(|nonce| derive_cell_clone_id(auth.actor.id, input.original_id, nonce));
    if let Some(id) = derived_id
        && cell_nonce_is_used(client, id).await?
    {
        return answer_repeat(client, auth, id).await;
    }
    // 404 covers miss + unviewable so clones can't probe private existence.
    let source = require_viewable_cell(client, auth, input.original_id)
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
    let source_fields = query_cell_field_find_for_source(
        client,
        &caller,
        source.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(map_cell_error)?;
    let source_items = query_cell_item_find_for_list(
        client,
        &caller,
        source.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(map_cell_error)?;
    let cap = usize::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap_or(usize::MAX);
    if source_fields.len() > cap || source_items.len() > cap {
        return Err(cell_clone_too_large());
    }
    let root_data = merge_clone_data(&source.data, patch);
    if !clone_data_tokens_fit(&root_data.to_string()) {
        return Err(cell_clone_too_large());
    }
    let root_bytes = query_cell_data_bytes(client, &root_data)
        .await
        .map_err(map_cell_error)?;
    if root_bytes > CELL_CLONE_DATA_BYTES_MAX {
        return Err(cell_clone_too_large());
    }
    // Deep mode: bulk-load the item cells once (not a per-item get in the
    // loop). Every item weighs, not every distinct cell, since a cell held
    // at two positions is copied twice. Their `data` stays text until the loop
    // parses it, one cell at a time. Shallow mode copies edges and needs no row
    // loads.
    let item_cells: std::collections::HashMap<Uuid, CellRow<JsonText>> = if deep {
        let ids: Vec<Uuid> = source_items.iter().map(|i| i.item_id).collect();
        let cells = query_cell_load_many_within(
            client,
            &caller,
            &ids,
            CELL_CLONE_DATA_BYTES_MAX - root_bytes,
        )
        .await
        .map_err(map_cell_error)?
        .ok_or_else(cell_clone_too_large)?;
        if !cells.iter().all(|c| clone_data_tokens_fit(c.data.as_str())) {
            return Err(cell_clone_too_large());
        }
        cells.into_iter().map(|c| (c.id, c)).collect()
    } else {
        std::collections::HashMap::new()
    };

    // Validate the patch and create the root before any relation copy — the
    // dispatcher wraps the whole handler in a transaction, so a later
    // failure rolls the root + its edges back together.
    admit_cloned_cell(
        client, &ctx.db, &source, &root_data, auth, validator, authorizer,
    )
    .await?;
    let inserted = insert_cell(
        client,
        derived_id,
        cloned_cell_input(&source, &root_data, auth),
    )
    .await
    .map_err(map_cell_error)?;
    let cloned_root = match inserted {
        CellInsert::Made(row) => *row,
        // a request with the same nonce was in flight beside this one, and won:
        // it wrote the fields and the items too
        CellInsert::Taken(id) => return answer_repeat(client, auth, id).await,
    };

    // Outgoing fields copy shallowly — the clone points at the same targets
    // (fields are references, not contents).
    for f in &source_fields {
        query_cell_field_set(client, cloned_root.id, &f.name, f.target_id)
            .await
            .map_err(map_cell_error)?;
    }

    // Items: deep clones each item cell and re-attaches it at the source
    // position (the clone's slot is fresh, no collision); shallow copies the
    // edge sharing both `item_id` and `position`.
    // `item_count` mirrors the TS metadata: deep-cloned item cells (0 in
    // shallow mode, where edges are merely copied). No skipped-item count is
    // tracked — surfacing it would leak the source's hidden-item count to
    // the cloner.
    let mut cloned_item_count: i64 = 0;
    for item in &source_items {
        let item_id = if deep {
            // Absent => deleted, or hidden from the caller, since the item
            // read; drop silently.
            let Some(cell) = item_cells.get(&item.item_id) else {
                continue;
            };
            // a copy, since a cell can be an item twice
            let cell = cell.clone().parse_data().map_err(map_cell_error)?;
            admit_cloned_cell(
                client, &ctx.db, &cell, &cell.data, auth, validator, authorizer,
            )
            .await?;
            let cloned = query_cell_create(client, cloned_cell_input(&cell, &cell.data, auth))
                .await
                .map_err(map_cell_error)?;
            cloned_item_count += 1;
            cloned.id
        } else {
            item.item_id
        };
        query_cell_item_insert(client, cloned_root.id, &item.position, item_id)
            .await
            .map_err(map_cell_error)?;
    }

    // Clone audit envelope (richer than the standard cell-mutation one):
    // `{original_id, new_id, deep, item_count, kind?}` — no skipped-item
    // count (it would leak the source's hidden-item count to the cloner).
    let mut meta = serde_json::Map::new();
    meta.insert("original_id".to_owned(), json!(source.id));
    meta.insert("new_id".to_owned(), json!(cloned_root.id));
    meta.insert("deep".to_owned(), json!(deep));
    meta.insert(
        "item_count".to_owned(),
        json!(if deep { cloned_item_count } else { 0 }),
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
    Ok(json!({ "cell": to_cell_json(cloned_root, CellAccess::Manage), "created": true }))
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
/// item / audit verbs — each with its pinned rate-limit class, ready to
/// concatenate into a consumer's [`fuz_actions::ActionRegistry`]. Reads
/// (`cell_get` / `cell_find`) are `Public` (optional auth — per-row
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
    let find_handler: ActionOutputHandler = Arc::new(|params: Value, ctx: ActionContext<'_>| {
        Box::pin(async move {
            // The wire schema is `with_default_fn(..., () => ({}))`, and
            // `parse_strict_params` maps absent params (and a direct
            // `Value::Null` caller) to `{}`, so this decodes to an empty
            // filter.
            let input: CellFindInput =
                parse_strict_params_allowing_null(params, CELL_FIND_NULLABLE)?;
            fuz_db::action_db_call!(ctx, handle_find(ctx.auth.actor(), input))
        })
    });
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
        ActionSpec::new_output(
            "cell_find",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            false,
            find_handler,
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
        .with_id_access(&[("original_id", IdAccess::View)]),
    ];
    // Grant / field / item / audit verbs concatenate their own spec sets.
    specs.extend(crate::cell_grant_action_specs::build_cell_grant_spec_set(
        Arc::clone(&roles),
        grant_create_authorizer,
        grant_revoke_authorizer,
    ));
    specs.extend(crate::cell_field_action_specs::build_cell_field_spec_set());
    specs.extend(crate::cell_item_action_specs::build_cell_item_spec_set());
    specs.extend(crate::cell_audit_action_specs::build_cell_audit_spec_set());
    specs
}

#[cfg(test)]
mod tests {
    use fuz_auth::RateLimitClass;

    use fuz_testing::assert_invalid_input_params;

    use super::{
        CELL_PATH_LENGTH_MAX, CellSpecSetOptions, build_cell_spec_set, validate_cell_find_ref,
        validate_cell_path, validate_find_limit,
    };

    #[test]
    fn validate_find_limit_bounds() {
        for ok in [None, Some(1), Some(500)] {
            assert!(
                validate_find_limit(ok, 500, "cell_field_find").is_ok(),
                "{ok:?}"
            );
        }
        for (bad, method) in [
            (Some(0), "cell_field_find"),
            (Some(501), "cell_item_find"),
            (Some(-1), "cell_item_find"),
        ] {
            let error =
                validate_find_limit(bad, 500, method).expect_err(&format!("{method} {bad:?}"));
            // the bound and the verb go to the debug log, not the wire
            assert_invalid_input_params(&error, None);
        }
    }

    /// Every mounted cell method with the rate-limit class its TS twin
    /// declares, in registration order.
    ///
    /// The sources are `auth/cell_action_specs.ts` and its siblings
    /// (`cell_grant_` / `cell_field_` / `cell_item_` / `cell_audit_`). A
    /// `None` row is a spec the twin declares no `rate_limit` on and is as
    /// load-bearing as a `Some` one — the dispatcher consults a bucket only
    /// when a class is declared, so an extra class throttles a method the twin
    /// does not.
    const EXPECTED_RATE_LIMITS: &[(&str, Option<RateLimitClass>)] = &[
        ("cell_create", Some(RateLimitClass::Account)),
        ("cell_get", Some(RateLimitClass::Ip)),
        ("cell_update", Some(RateLimitClass::Mutation)),
        ("cell_delete", Some(RateLimitClass::Mutation)),
        ("cell_find", Some(RateLimitClass::Ip)),
        ("cell_clone", Some(RateLimitClass::Account)),
        ("cell_grant_create", Some(RateLimitClass::Mutation)),
        ("cell_grant_revoke", Some(RateLimitClass::Mutation)),
        ("cell_grant_find", None),
        ("cell_field_set", Some(RateLimitClass::Mutation)),
        ("cell_field_remove", Some(RateLimitClass::Mutation)),
        ("cell_field_find", Some(RateLimitClass::Ip)),
        ("cell_item_insert", Some(RateLimitClass::Mutation)),
        ("cell_item_move", Some(RateLimitClass::Mutation)),
        ("cell_item_remove", Some(RateLimitClass::Mutation)),
        ("cell_item_find", Some(RateLimitClass::Ip)),
        ("cell_audit_find", Some(RateLimitClass::Account)),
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
    fn cell_find_ref_takes_the_fact_hash_grammar() {
        let hex = "abcdef0123456789".repeat(4);
        assert!(validate_cell_find_ref(&format!("blake3:{hex}")).is_ok());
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
            assert!(validate_cell_find_ref(&refused).is_err(), "{refused}");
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
