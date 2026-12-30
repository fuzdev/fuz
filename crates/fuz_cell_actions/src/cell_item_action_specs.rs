//! Cell-item RPC handlers + [`build_cell_item_spec_set`].
//!
//! Four verbs (`cell_item_insert` / `cell_item_move` / `cell_item_remove` /
//! `cell_item_find`) bound to canonical [`ActionSpec`]s, concatenated into
//! the cell spec set by `build_cell_spec_set`.
//!
//! - `insert` — admin / owner / editor-grant on the list may insert; the
//!   item cell must be view-admitted. `cell_item_position_taken` on a
//!   `(list_id, position)` unique violation.
//! - `move` — admin / owner / editor-grant on the list, and only a slot the
//!   forward `find` shows the caller: a slot whose item cell is hidden or
//!   soft-deleted answers the same 404 as an empty slot (the view check is
//!   in the move's one `UPDATE`, so a hidden slot never reaches the
//!   collision check). `cell_item_position_taken` when a listed slot moves
//!   onto an occupied key, whoever's item cell sits there.
//! - `remove` — admin / owner / editor-grant on the list. Idempotent, and
//!   reaches any slot: `removed` reports occupancy even when the item cell is
//!   hidden (never its identity), so an editor can clear an edge to a cell
//!   they can't view. The item cell itself is untouched.
//! - `find` — bidirectional, either direction a keyset page
//!   (`fuz_db::find_page`) of up to `limit`
//!   ([`CELL_RELATION_FIND_LIMIT_DEFAULT`] when omitted) items whose other
//!   end the caller may view — the view predicate runs in SQL, before the
//!   limit — with each still viewable far end's cell once on `with_cells`.
//!   Forward (`list_id`) gates on view of the list, then pages the items
//!   whose item cell is viewable (strict target-visibility). Reverse
//!   (`item_id`) gates on view of the item cell, then pages the items
//!   whose list is viewable.
//!
//! All paths 404-mask on cell-miss / tier-denial — every cell gate here is
//! one of `cell_action_specs`' shared helpers (`lock_editable_cell`, the
//! edit gate and the row lock; `require_link_end_viewable`, a link's far end
//! read under that lock; `require_viewable_cell_optional_auth`), each masking
//! a miss and its own tier's denial alike. `insert` / `move` / `remove` emit
//! `cell_item_insert` / `cell_item_move` / `cell_item_remove` audit events
//! in-tx with the mutation. Mirrors the TS `cell_item_actions.ts`.
//!
//! A list's items are its content: an `insert`, a `move`, and a `remove`
//! that removes an item move the list's `revision`, `updated_at` and
//! `updated_by`, under the list's row lock. Each answers the list's `revision`
//! as it leaves it, the next `expected_revision` of a client that sent one.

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
    CELL_RELATION_FIND_LIMIT_DEFAULT, CELL_RELATION_FIND_LIMIT_MAX, bump_cell_revision,
    emit_cell_audit, far_end_cells, lock_editable_cell, map_cell_error, parse_relation_find_cursor,
    relation_find_cursor_in_direction, require_link_end_viewable,
    require_viewable_cell_optional_auth, validate_find_limit, validate_with_cells_limit,
};
use fuz_cell::cell_access_sql::CellCaller;
use fuz_cell::cell_item_queries::{
    query_cell_item_find_for_item, query_cell_item_find_for_list, query_cell_item_insert,
    query_cell_item_move, query_cell_item_remove,
};
use fuz_cell::cell_item_schema::{
    CELL_ITEM_FIND_FORWARD_CURSOR_GRAMMAR, CELL_ITEM_FIND_REVERSE_CURSOR_GRAMMAR,
    CellItemFindInput, CellItemInsertInput, CellItemMoveInput, CellItemRemoveInput, CellItemRow,
    is_valid_position,
};
use fuz_cell::cell_queries::CellForCaller;
use fuz_cell::error::CellError;
use fuz_db::find_page::{FindPageNaturalKind, FindPageNaturalPosition, to_find_page_natural};
use uuid::Uuid;

// -- Error reasons (mirror TS `cell_item_action_specs.ts`) ------------------

/// `cell_item_find` got neither `list_id` nor `item_id` (or both).
pub const ERROR_CELL_ITEM_FIND_REQUIRES_LIST_OR_ITEM: &str = "cell_item_find_requires_list_or_item";
/// `(list_id, position)` collision on insert / move. The client refreshes
/// its fractional-index bracket and retries.
pub const ERROR_CELL_ITEM_POSITION_TAKEN: &str = "cell_item_position_taken";

// -- Helpers ----------------------------------------------------------------

/// `cell_item_find` keys whose TS twin is `optional(nullable(…))`: a `null`
/// `cursor` is the first page, as an absent one is.
const RELATION_FIND_NULLABLE: &[&str] = &["cursor"];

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

/// Map a write error, translating a `(list_id, position)` unique
/// violation to [`position_taken`].
pub(crate) fn map_item_write_error(err: CellError) -> JsonrpcError {
    if let CellError::Db(e) = &err
        && is_pg_unique_violation(e)
    {
        return position_taken();
    }
    map_cell_error(err)
}

/// Serialize an item row to its `CellItemJson` wire value.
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
    // The items are the list's content: the list gated on edit and
    // written under its row lock, moving its revision and stamps.
    lock_editable_cell(client, auth, input.list_id, input.expected_revision).await?;
    // Item cell must be view-admitted, read under the list's lock — otherwise
    // insert leaks existence.
    require_link_end_viewable(client, auth, input.item_id).await?;
    let metadata = json!({
        "list_id": input.list_id,
        "position": input.position,
        "item_id": input.item_id,
    });
    let row = query_cell_item_insert(client, input.list_id, &input.position, input.item_id)
        .await
        .map_err(map_item_write_error)?;
    let revision = bump_cell_revision(client, auth, input.list_id).await?;
    emit_cell_audit(ctx, client, auth, AuditEventType::CellItemInsert, metadata).await?;
    Ok(json!({ "item": item_to_value(&row)?, "revision": revision }))
}

async fn handle_item_move<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellItemMoveInput,
) -> Result<Value, JsonrpcError> {
    validate_position(&input.position)?;
    validate_position(&input.new_position)?;
    lock_editable_cell(client, auth, input.list_id, input.expected_revision).await?;
    let metadata = json!({
        "list_id": input.list_id,
        "position_old": input.position,
        "position_new": input.new_position,
    });
    // Only a slot forward `cell_item_find` shows the caller moves; a hidden
    // or soft-deleted item cell's slot answers as an empty one.
    let row = query_cell_item_move(
        client,
        &CellCaller::new(Some(auth)),
        input.list_id,
        &input.position,
        &input.new_position,
    )
    .await
    .map_err(map_item_write_error)?;
    let Some(row) = row else {
        // No slot the caller may move — empty, raced with a deleter, or its
        // item cell hidden or gone; one answer for all.
        return Err(fuz_http::not_found(
            "cell_item",
            Some(crate::cell_action_specs::ERROR_CELL_NOT_FOUND),
        ));
    };
    let revision = bump_cell_revision(client, auth, input.list_id).await?;
    emit_cell_audit(ctx, client, auth, AuditEventType::CellItemMove, metadata).await?;
    Ok(json!({ "item": item_to_value(&row)?, "revision": revision }))
}

async fn handle_item_remove<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellItemRemoveInput,
) -> Result<Value, JsonrpcError> {
    validate_position(&input.position)?;
    let CellForCaller { cell: list, .. } =
        lock_editable_cell(client, auth, input.list_id, input.expected_revision).await?;
    let removed = query_cell_item_remove(client, input.list_id, &input.position)
        .await
        .map_err(map_cell_error)?;
    // Only a remove that removed an item changed the list's content.
    let mut revision = list.revision;
    if let Some(row) = &removed {
        revision = bump_cell_revision(client, auth, input.list_id).await?;
        emit_cell_audit(
            ctx,
            client,
            auth,
            AuditEventType::CellItemRemove,
            json!({ "list_id": row.list_id, "position": row.position, "item_id": row.item_id }),
        )
        .await?;
    }
    Ok(json!({ "ok": true, "removed": removed.is_some(), "revision": revision }))
}

async fn handle_item_find<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellItemFindInput,
) -> Result<Value, JsonrpcError> {
    validate_find_limit(input.limit, CELL_RELATION_FIND_LIMIT_MAX, "cell_item_find")?;
    let limit = input.limit.unwrap_or(CELL_RELATION_FIND_LIMIT_DEFAULT);
    // The cursor's grammar, either direction's, as the twin's schema holds it
    // — last of its checks, `cursor` being its last field.
    let cursor = parse_relation_find_cursor(
        input.cursor.as_ref(),
        "cell_item_find",
        [
            &CELL_ITEM_FIND_FORWARD_CURSOR_GRAMMAR,
            &CELL_ITEM_FIND_REVERSE_CURSOR_GRAMMAR,
        ],
    )?;
    // Exactly one endpoint — after the checks the TS twin's schema makes, as
    // its handler guard runs after them.
    let (forward, end_id) = match (input.list_id, input.item_id) {
        (Some(list_id), None) => (true, list_id),
        (None, Some(item_id)) => (false, item_id),
        _ => {
            return Err(fuz_http::invalid_input_params(
                "cell_item_find requires exactly one of list_id or item_id",
                Some(ERROR_CELL_ITEM_FIND_REQUIRES_LIST_OR_ITEM),
            ));
        }
    };
    validate_with_cells_limit(input.with_cells, input.limit, "cell_item_find")?;
    // A cursor is a position in the direction that minted it, named by its
    // tag: in the other it is no position, and refused.
    let grammar = if forward {
        &CELL_ITEM_FIND_FORWARD_CURSOR_GRAMMAR
    } else {
        &CELL_ITEM_FIND_REVERSE_CURSOR_GRAMMAR
    };
    let after = relation_find_cursor_in_direction(cursor, "cell_item_find", grammar)?;
    let caller = CellCaller::new(auth);
    // one past the page, to learn whether a next one exists
    let fetch = Some(limit + 1);
    let page_size = usize::try_from(limit).unwrap_or(0);
    let tag = grammar.tags[0];
    let (page, far_ends) = if forward {
        // Forward: gate on view of the list, then page the viewable item cells.
        let list = require_viewable_cell_optional_auth(client, auth, end_id)
            .await?
            .cell;
        let rows = query_cell_item_find_for_list(
            client,
            &caller,
            list.id,
            fetch,
            after.as_ref().map(|a| a.key.as_str()),
        )
        .await
        .map_err(map_cell_error)?;
        let rows = rows
            .into_iter()
            .map(|row| {
                let position = FindPageNaturalPosition {
                    edge: None,
                    key: row.position.clone(),
                };
                (row, position)
            })
            .collect();
        let page = to_find_page_natural(rows, page_size, tag, FindPageNaturalKind::Position)
            .map_err(|e| fuz_http::internal_error_with_source("cell_item_find page", &e))?;
        let far_ends: Vec<Uuid> = page.rows.iter().map(|i| i.item_id).collect();
        (page, far_ends)
    } else {
        // Reverse: 2-layer authz. Gate on view of the item cell, then page the
        // rows naming it whose list is viewable — in SQL before the limit, so
        // hidden lists never crowd out visible ones.
        let item = require_viewable_cell_optional_auth(client, auth, end_id)
            .await?
            .cell;
        let rows = query_cell_item_find_for_item(client, &caller, item.id, fetch, after.as_ref())
            .await
            .map_err(map_cell_error)?;
        let page = to_find_page_natural(rows, page_size, tag, FindPageNaturalKind::Position)
            .map_err(|e| fuz_http::internal_error_with_source("cell_item_find page", &e))?;
        let far_ends: Vec<Uuid> = page.rows.iter().map(|i| i.list_id).collect();
        (page, far_ends)
    };
    let rows = page
        .rows
        .iter()
        .map(item_to_value)
        .collect::<Result<Vec<Value>, _>>()?;
    let mut response = serde_json::Map::new();
    response.insert("rows".to_owned(), Value::Array(rows));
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
/// `move` / `remove` carry side effects and require an authenticated actor;
/// `find` is a public read (the view predicate filters each page in SQL).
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
        .with_id_access(&[("list_id", IdAccess::Edit), ("item_id", IdAccess::View)]),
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
        .with_id_access(&[("list_id", IdAccess::Edit)]),
        ActionSpec::with_side_effects(
            "cell_item_remove",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellItemRemoveInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_item_remove(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("list_id", IdAccess::Edit)]),
        ActionSpec::read_only(
            "cell_item_find",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(|params, ctx| {
                    Box::pin(async move {
                        let input: CellItemFindInput =
                            parse_strict_params_allowing_null(params, RELATION_FIND_NULLABLE)?;
                        fuz_db::action_db_call!(ctx, handle_item_find(ctx.auth.actor(), input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Ip)
        .with_id_access(&[("list_id", IdAccess::View), ("item_id", IdAccess::View)]),
    ]
}
