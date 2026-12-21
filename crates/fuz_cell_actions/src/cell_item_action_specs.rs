//! Cell-item RPC handlers + [`build_cell_item_spec_set`].
//!
//! Four verbs (`cell_item_insert` / `cell_item_move` / `cell_item_delete` /
//! `cell_item_list`) bound to canonical [`ActionSpec`]s, concatenated into
//! the cell spec set by `build_cell_spec_set`.
//!
//! - `insert` — admin / owner / editor-grant on `parent` may insert;
//!   `child` must be view-admitted. `cell_item_position_taken` on a
//!   `(parent_id, position)` unique violation.
//! - `move` — admin / owner / editor-grant on `parent`, and only a slot
//!   forward `list` shows the caller: a slot whose child is hidden or
//!   soft-deleted answers the same 404 as an empty slot (the view check is
//!   in the move's one `UPDATE`, so a hidden slot never reaches the
//!   collision check). `cell_item_position_taken` when a listed slot moves
//!   onto an occupied key, whoever's child sits there.
//! - `delete` — admin / owner / editor-grant on `parent`. Idempotent, and
//!   reaches any slot: `deleted` reports occupancy even when the child is
//!   hidden (never its identity), so an editor can clear an edge to a cell
//!   they can't view.
//! - `list` — bidirectional, either direction a keyset page
//!   (`fuz_db::list_page`) of up to `limit`
//!   ([`CELL_RELATION_LIST_LIMIT_DEFAULT`] when omitted) items whose other
//!   end the caller may view — the view predicate runs in SQL, before the
//!   limit — with each far end's cell once on `with_cells`. Forward (`parent_id`) gates on view of `parent`, then pages
//!   the items whose child is viewable (strict target-visibility). Reverse
//!   (`child_id`) gates on view of `child`, then pages the items whose
//!   parent is viewable.
//!
//! All paths 404-mask on cell-miss / tier-denial — every cell gate here is
//! one of `cell_action_specs`' shared helpers (`lock_editable_cell`, the
//! edit gate and the row lock; `require_link_end_viewable`, a link's far end
//! read under that lock; `require_viewable_cell_optional_auth`), each masking
//! a miss and its own tier's denial alike. `insert` / `move` / `delete` emit
//! `cell_item_insert` / `cell_item_move` / `cell_item_delete` audit events
//! in-tx with the mutation. Mirrors the TS `cell_item_actions.ts`.
//!
//! An item list is its parent's content: an `insert`, a `move`, and a
//! `delete` that removes an item move the parent's `revision`, under the
//! parent's row lock.

use deadpool_postgres::GenericClient;
use fuz_actions::action_context::ActionContext;
use fuz_actions::action_handler;
use fuz_actions::action_spec::ActionSpec;
use fuz_auth::{
    AuditEventType, AuthSpec, CredentialGate, IdAccess, RateLimitClass, RequestActorContext,
};
use fuz_db::is_pg_unique_violation;
use fuz_http::{InputShape, JsonrpcError, parse_strict_params, parse_strict_params_allowing_null};
use serde_json::{Value, json};

use crate::cell_action_specs::{
    CELL_RELATION_LIST_LIMIT_DEFAULT, CELL_RELATION_LIST_LIMIT_MAX, bump_cell_revision,
    emit_cell_audit, far_end_cells, lock_editable_cell, map_cell_error, parse_relation_list_cursor,
    relation_list_cursor_in_direction, require_link_end_viewable,
    require_viewable_cell_optional_auth, validate_list_limit, validate_with_cells_limit,
};
use fuz_cell::cell_access_sql::CellCaller;
use fuz_cell::cell_item_queries::{
    query_cell_item_delete, query_cell_item_insert, query_cell_item_list_for_child,
    query_cell_item_list_for_parent, query_cell_item_move,
};
use fuz_cell::cell_item_schema::{
    CELL_ITEM_LIST_CHILD_CURSOR_GRAMMAR, CELL_ITEM_LIST_PARENT_CURSOR_GRAMMAR, CellItemDeleteInput,
    CellItemInsertInput, CellItemListInput, CellItemMoveInput, CellItemRow, is_valid_position,
};
use fuz_cell::error::CellError;
use fuz_db::list_page::{ListPageNaturalKind, ListPageNaturalPosition, to_list_page_natural};
use uuid::Uuid;

// -- Error reasons (mirror TS `cell_item_action_specs.ts`) ------------------

/// `cell_item_list` got neither `parent_id` nor `child_id` (or both).
pub const ERROR_CELL_ITEM_LIST_REQUIRES_PARENT_OR_CHILD: &str =
    "cell_item_list_requires_parent_or_child";
/// `(parent_id, position)` collision on insert / move. The client refreshes
/// its fractional-index bracket and retries.
pub const ERROR_CELL_ITEM_POSITION_TAKEN: &str = "cell_item_position_taken";

// -- Helpers ----------------------------------------------------------------

/// `cell_item_list` keys whose TS twin is `optional(nullable(…))`: a `null`
/// `cursor` is the first page, as an absent one is.
const RELATION_LIST_NULLABLE: &[&str] = &["cursor"];

/// Reject a position outside the base62 fractional-index grammar (mirrors
/// the TS `CellItemPosition` brand). Validated before any fetch.
pub(crate) fn validate_position(position: &str) -> Result<(), JsonrpcError> {
    if is_valid_position(position) {
        return Ok(());
    }
    Err(fuz_http::invalid_input_params(
        "cell item position must be a base62 fractional-index key (1-200 chars)",
        None,
    ))
}

/// The `cell_item_position_taken` invalid-params error.
fn position_taken() -> JsonrpcError {
    fuz_http::invalid_params(
        "cell_item position taken",
        Some(ERROR_CELL_ITEM_POSITION_TAKEN),
    )
}

/// Map a write error, translating a `(parent_id, position)` unique
/// violation to [`position_taken`].
pub(crate) fn map_item_write_error(err: CellError) -> JsonrpcError {
    if let CellError::Db(e) = &err
        && is_pg_unique_violation(e)
    {
        return position_taken();
    }
    map_cell_error(err, false)
}

/// Serialize an item row to its `ItemJson` wire value.
fn item_to_value(row: &CellItemRow) -> Result<Value, JsonrpcError> {
    serde_json::to_value(row)
        .map_err(|e| fuz_http::internal_error_with_source("cell item serialize failed", &e))
}

// -- Handlers ---------------------------------------------------------------

async fn handle_item_insert<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellItemInsertInput,
) -> Result<Value, JsonrpcError> {
    validate_position(&input.position)?;
    // The item list is the parent's content: the parent gated on edit and
    // written under its row lock, moving its revision.
    lock_editable_cell(client, auth, input.parent_id).await?;
    // Child must be view-admitted, read under the parent's lock — otherwise
    // insert leaks existence.
    require_link_end_viewable(client, auth, input.child_id).await?;
    let metadata = json!({
        "parent_id": input.parent_id,
        "position": input.position,
        "child_id": input.child_id,
    });
    let row = query_cell_item_insert(client, input.parent_id, &input.position, input.child_id)
        .await
        .map_err(map_item_write_error)?;
    bump_cell_revision(client, input.parent_id).await?;
    emit_cell_audit(ctx, client, auth, AuditEventType::CellItemInsert, metadata).await?;
    Ok(json!({ "item": item_to_value(&row)? }))
}

async fn handle_item_move<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellItemMoveInput,
) -> Result<Value, JsonrpcError> {
    validate_position(&input.position)?;
    validate_position(&input.new_position)?;
    lock_editable_cell(client, auth, input.parent_id).await?;
    let metadata = json!({
        "parent_id": input.parent_id,
        "position_old": input.position,
        "position_new": input.new_position,
    });
    // Only a slot forward `cell_item_list` shows the caller moves; a hidden
    // or soft-deleted child's slot answers as an empty one.
    let row = query_cell_item_move(
        client,
        &CellCaller::new(Some(auth)),
        input.parent_id,
        &input.position,
        &input.new_position,
    )
    .await
    .map_err(map_item_write_error)?;
    let Some(row) = row else {
        // No slot the caller may move — empty, raced with a deleter, or its
        // child hidden or gone; one answer for all.
        return Err(fuz_http::not_found(
            "cell_item",
            Some(crate::cell_action_specs::ERROR_CELL_NOT_FOUND),
        ));
    };
    bump_cell_revision(client, input.parent_id).await?;
    emit_cell_audit(ctx, client, auth, AuditEventType::CellItemMove, metadata).await?;
    Ok(json!({ "item": item_to_value(&row)? }))
}

async fn handle_item_delete<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellItemDeleteInput,
) -> Result<Value, JsonrpcError> {
    validate_position(&input.position)?;
    lock_editable_cell(client, auth, input.parent_id).await?;
    let deleted = query_cell_item_delete(client, input.parent_id, &input.position)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    // Only a delete that removed an item changed the parent's content.
    if let Some(row) = &deleted {
        bump_cell_revision(client, input.parent_id).await?;
        emit_cell_audit(
            ctx,
            client,
            auth,
            AuditEventType::CellItemDelete,
            json!({ "parent_id": row.parent_id, "position": row.position, "child_id": row.child_id }),
        )
        .await?;
    }
    Ok(json!({ "ok": true, "deleted": deleted.is_some() }))
}

async fn handle_item_list<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellItemListInput,
) -> Result<Value, JsonrpcError> {
    validate_list_limit(input.limit, CELL_RELATION_LIST_LIMIT_MAX, "cell_item_list")?;
    let limit = input.limit.unwrap_or(CELL_RELATION_LIST_LIMIT_DEFAULT);
    // The cursor's grammar, either direction's, as the twin's schema holds it
    // — last of its checks, `cursor` being its last field.
    let cursor = parse_relation_list_cursor(
        input.cursor.as_ref(),
        "cell_item_list",
        [
            &CELL_ITEM_LIST_PARENT_CURSOR_GRAMMAR,
            &CELL_ITEM_LIST_CHILD_CURSOR_GRAMMAR,
        ],
    )?;
    // Exactly one endpoint — after the checks the TS twin's schema makes, as
    // its handler guard runs after them.
    let (forward, end_id) = match (input.parent_id, input.child_id) {
        (Some(parent_id), None) => (true, parent_id),
        (None, Some(child_id)) => (false, child_id),
        _ => {
            return Err(fuz_http::invalid_input_params(
                "cell_item_list requires exactly one of parent_id or child_id",
                Some(ERROR_CELL_ITEM_LIST_REQUIRES_PARENT_OR_CHILD),
            ));
        }
    };
    validate_with_cells_limit(input.with_cells, input.limit, "cell_item_list")?;
    // A cursor is a position in the direction that minted it, named by its
    // tag: in the other it is no position, and refused.
    let grammar = if forward {
        &CELL_ITEM_LIST_PARENT_CURSOR_GRAMMAR
    } else {
        &CELL_ITEM_LIST_CHILD_CURSOR_GRAMMAR
    };
    let after = relation_list_cursor_in_direction(cursor, "cell_item_list", grammar)?;
    let caller = CellCaller::new(auth);
    // one past the page, to learn whether a next one exists
    let fetch = Some(limit + 1);
    let page_size = usize::try_from(limit).unwrap_or(0);
    let tag = grammar.tags[0];
    let (page, far_ends) = if forward {
        // Forward: gate on view of `parent`, then page the viewable children.
        let parent = require_viewable_cell_optional_auth(client, auth, end_id)
            .await?
            .cell;
        let rows = query_cell_item_list_for_parent(
            client,
            &caller,
            parent.id,
            fetch,
            after.as_ref().map(|a| a.key.as_str()),
        )
        .await
        .map_err(|e| map_cell_error(e, false))?;
        let rows = rows
            .into_iter()
            .map(|row| {
                let position = ListPageNaturalPosition {
                    edge: None,
                    key: row.position.clone(),
                };
                (row, position)
            })
            .collect();
        let page = to_list_page_natural(rows, page_size, tag, ListPageNaturalKind::Position)
            .map_err(|e| fuz_http::internal_error_with_source("cell_item_list page", &e))?;
        let far_ends: Vec<Uuid> = page.items.iter().map(|i| i.child_id).collect();
        (page, far_ends)
    } else {
        // Reverse: 2-layer authz. Gate on view of child, then page the items
        // whose parent is viewable — in SQL before the limit, so hidden
        // parents never crowd out visible ones.
        let child = require_viewable_cell_optional_auth(client, auth, end_id)
            .await?
            .cell;
        let rows = query_cell_item_list_for_child(client, &caller, child.id, fetch, after.as_ref())
            .await
            .map_err(|e| map_cell_error(e, false))?;
        let page = to_list_page_natural(rows, page_size, tag, ListPageNaturalKind::Position)
            .map_err(|e| fuz_http::internal_error_with_source("cell_item_list page", &e))?;
        let far_ends: Vec<Uuid> = page.items.iter().map(|i| i.parent_id).collect();
        (page, far_ends)
    };
    let items = page
        .items
        .iter()
        .map(item_to_value)
        .collect::<Result<Vec<Value>, _>>()?;
    let mut response = serde_json::Map::new();
    response.insert("items".to_owned(), Value::Array(items));
    response.insert(
        "next_cursor".to_owned(),
        page.next_cursor.map_or(Value::Null, Value::String),
    );
    if input.with_cells == Some(true) {
        response.insert(
            "cells".to_owned(),
            far_end_cells(client, auth, &far_ends).await?,
        );
    }
    Ok(Value::Object(response))
}

// -- Spec construction ------------------------------------------------------

/// Build the four `cell_item_*` [`ActionSpec`]s.
///
/// Concatenated into the cell spec set by `build_cell_spec_set`. `insert` /
/// `move` / `delete` carry side effects and require an authenticated actor;
/// `list` is a public read (the view predicate filters each page in SQL).
#[must_use]
pub fn build_cell_item_spec_set() -> Vec<ActionSpec> {
    vec![
        ActionSpec::with_side_effects(
            "cell_item_insert",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellItemInsertInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_item_insert(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("parent_id", IdAccess::Edit), ("child_id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            "cell_item_move",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellItemMoveInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_item_move(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("parent_id", IdAccess::Edit)]),
        ActionSpec::with_side_effects(
            "cell_item_delete",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellItemDeleteInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_item_delete(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("parent_id", IdAccess::Edit)]),
        ActionSpec::read_only(
            "cell_item_list",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(|params, ctx| {
                    Box::pin(async move {
                        let input: CellItemListInput =
                            parse_strict_params_allowing_null(params, RELATION_LIST_NULLABLE)?;
                        fuz_db::action_db_call!(ctx, handle_item_list(ctx.auth.actor(), input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Ip)
        .with_id_access(&[("parent_id", IdAccess::View), ("child_id", IdAccess::View)]),
    ]
}
