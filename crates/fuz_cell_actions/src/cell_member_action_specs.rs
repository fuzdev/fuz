//! Cell-member RPC handlers + [`build_cell_member_spec_set`].
//!
//! Four verbs (`cell_member_insert` / `cell_member_move` / `cell_member_remove` /
//! `cell_member_list`) bound to canonical [`ActionSpec`]s, concatenated into
//! the cell spec set by `build_cell_spec_set`.
//!
//! - `insert` — admin / owner / editor-grant on the list may insert; the
//!   member cell must be view-admitted. `cell_member_position_taken` on a
//!   `(list_id, position)` unique violation.
//! - `move` — admin / owner / editor-grant on the list, and only a slot the
//!   forward `list` shows the caller: a slot whose member cell is hidden or
//!   soft-deleted answers the same 404 as an empty slot (the view check is
//!   in the move's one `UPDATE`, so a hidden slot never reaches the
//!   collision check). `cell_member_position_taken` when a listed slot moves
//!   onto an occupied key, whoever's member cell sits there.
//! - `remove` — admin / owner / editor-grant on the list. Idempotent, and
//!   reaches any slot: `removed` reports occupancy even when the member cell is
//!   hidden (never its identity), so an editor can clear an edge to a cell
//!   they can't view. The member cell itself is untouched.
//! - `list` — bidirectional, either direction a keyset page
//!   (`fuz_db::list_page`) of up to `limit`
//!   ([`CELL_RELATION_LIST_LIMIT_DEFAULT`] when omitted) members whose other
//!   end the caller may view — the view predicate runs in SQL, before the
//!   limit — with each still viewable far end's cell once on `with_cells`.
//!   Forward (`list_id`) gates on view of the list, then pages the members
//!   whose member cell is viewable (strict target-visibility). Reverse
//!   (`member_id`) gates on view of the member cell, then pages the members
//!   whose list is viewable.
//!
//! All paths 404-mask on cell-miss / tier-denial — every cell gate here is
//! one of `cell_action_specs`' shared helpers (`lock_editable_cell`, the
//! edit gate and the row lock; `require_link_end_viewable`, a link's far end
//! read under that lock; `require_viewable_cell_optional_auth`), each masking
//! a miss and its own tier's denial alike. `insert` / `move` / `remove` emit
//! `cell_member_insert` / `cell_member_move` / `cell_member_remove` audit events
//! in-tx with the mutation. Mirrors the TS `cell_member_actions.ts`.
//!
//! A member list is its list's content: an `insert`, a `move`, and a
//! `remove` that removes a member move the list's `revision`, under the
//! list's row lock.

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
use fuz_cell::cell_member_queries::{
    query_cell_member_insert, query_cell_member_list_for_list, query_cell_member_list_for_member,
    query_cell_member_move, query_cell_member_remove,
};
use fuz_cell::cell_member_schema::{
    CELL_MEMBER_LIST_FORWARD_CURSOR_GRAMMAR, CELL_MEMBER_LIST_REVERSE_CURSOR_GRAMMAR,
    CellMemberInsertInput, CellMemberListInput, CellMemberMoveInput, CellMemberRemoveInput,
    CellMemberRow, is_valid_position,
};
use fuz_cell::error::CellError;
use fuz_db::list_page::{ListPageNaturalKind, ListPageNaturalPosition, to_list_page_natural};
use uuid::Uuid;

// -- Error reasons (mirror TS `cell_member_action_specs.ts`) ------------------

/// `cell_member_list` got neither `list_id` nor `member_id` (or both).
pub const ERROR_CELL_MEMBER_LIST_REQUIRES_LIST_OR_MEMBER: &str =
    "cell_member_list_requires_list_or_member";
/// `(list_id, position)` collision on insert / move. The client refreshes
/// its fractional-index bracket and retries.
pub const ERROR_CELL_MEMBER_POSITION_TAKEN: &str = "cell_member_position_taken";

// -- Helpers ----------------------------------------------------------------

/// `cell_member_list` keys whose TS twin is `optional(nullable(…))`: a `null`
/// `cursor` is the first page, as an absent one is.
const RELATION_LIST_NULLABLE: &[&str] = &["cursor"];

/// Reject a position outside the base62 fractional-index grammar (mirrors
/// the TS `CellMemberPosition` brand). Validated before any fetch.
pub(crate) fn validate_position(position: &str) -> Result<(), JsonrpcError> {
    if is_valid_position(position) {
        return Ok(());
    }
    Err(fuz_http::invalid_input_params(
        "cell member position must be a base62 fractional-index key (1-200 chars)",
        None,
    ))
}

/// The `cell_member_position_taken` invalid-params error.
fn position_taken() -> JsonrpcError {
    fuz_http::invalid_params(
        "cell_member position taken",
        Some(ERROR_CELL_MEMBER_POSITION_TAKEN),
    )
}

/// Map a write error, translating a `(list_id, position)` unique
/// violation to [`position_taken`].
pub(crate) fn map_member_write_error(err: CellError) -> JsonrpcError {
    if let CellError::Db(e) = &err
        && is_pg_unique_violation(e)
    {
        return position_taken();
    }
    map_cell_error(err, false)
}

/// Serialize a member row to its `CellMemberJson` wire value.
fn member_to_value(row: &CellMemberRow) -> Result<Value, JsonrpcError> {
    serde_json::to_value(row)
        .map_err(|e| fuz_http::internal_error_with_source("cell member serialize failed", &e))
}

// -- Handlers ---------------------------------------------------------------

async fn handle_member_insert<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellMemberInsertInput,
) -> Result<Value, JsonrpcError> {
    validate_position(&input.position)?;
    // The member list is the list's content: the list gated on edit and
    // written under its row lock, moving its revision.
    lock_editable_cell(client, auth, input.list_id).await?;
    // Member cell must be view-admitted, read under the list's lock — otherwise
    // insert leaks existence.
    require_link_end_viewable(client, auth, input.member_id).await?;
    let metadata = json!({
        "list_id": input.list_id,
        "position": input.position,
        "member_id": input.member_id,
    });
    let row = query_cell_member_insert(client, input.list_id, &input.position, input.member_id)
        .await
        .map_err(map_member_write_error)?;
    bump_cell_revision(client, input.list_id).await?;
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellMemberInsert,
        metadata,
    )
    .await?;
    Ok(json!({ "member": member_to_value(&row)? }))
}

async fn handle_member_move<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellMemberMoveInput,
) -> Result<Value, JsonrpcError> {
    validate_position(&input.position)?;
    validate_position(&input.new_position)?;
    lock_editable_cell(client, auth, input.list_id).await?;
    let metadata = json!({
        "list_id": input.list_id,
        "position_old": input.position,
        "position_new": input.new_position,
    });
    // Only a slot forward `cell_member_list` shows the caller moves; a hidden
    // or soft-deleted member cell's slot answers as an empty one.
    let row = query_cell_member_move(
        client,
        &CellCaller::new(Some(auth)),
        input.list_id,
        &input.position,
        &input.new_position,
    )
    .await
    .map_err(map_member_write_error)?;
    let Some(row) = row else {
        // No slot the caller may move — empty, raced with a deleter, or its
        // member cell hidden or gone; one answer for all.
        return Err(fuz_http::not_found(
            "cell_member",
            Some(crate::cell_action_specs::ERROR_CELL_NOT_FOUND),
        ));
    };
    bump_cell_revision(client, input.list_id).await?;
    emit_cell_audit(ctx, client, auth, AuditEventType::CellMemberMove, metadata).await?;
    Ok(json!({ "member": member_to_value(&row)? }))
}

async fn handle_member_remove<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellMemberRemoveInput,
) -> Result<Value, JsonrpcError> {
    validate_position(&input.position)?;
    lock_editable_cell(client, auth, input.list_id).await?;
    let removed = query_cell_member_remove(client, input.list_id, &input.position)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    // Only a remove that removed a member changed the list's content.
    if let Some(row) = &removed {
        bump_cell_revision(client, input.list_id).await?;
        emit_cell_audit(
            ctx,
            client,
            auth,
            AuditEventType::CellMemberRemove,
            json!({ "list_id": row.list_id, "position": row.position, "member_id": row.member_id }),
        )
        .await?;
    }
    Ok(json!({ "ok": true, "removed": removed.is_some() }))
}

async fn handle_member_list<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellMemberListInput,
) -> Result<Value, JsonrpcError> {
    validate_list_limit(
        input.limit,
        CELL_RELATION_LIST_LIMIT_MAX,
        "cell_member_list",
    )?;
    let limit = input.limit.unwrap_or(CELL_RELATION_LIST_LIMIT_DEFAULT);
    // The cursor's grammar, either direction's, as the twin's schema holds it
    // — last of its checks, `cursor` being its last field.
    let cursor = parse_relation_list_cursor(
        input.cursor.as_ref(),
        "cell_member_list",
        [
            &CELL_MEMBER_LIST_FORWARD_CURSOR_GRAMMAR,
            &CELL_MEMBER_LIST_REVERSE_CURSOR_GRAMMAR,
        ],
    )?;
    // Exactly one endpoint — after the checks the TS twin's schema makes, as
    // its handler guard runs after them.
    let (forward, end_id) = match (input.list_id, input.member_id) {
        (Some(list_id), None) => (true, list_id),
        (None, Some(member_id)) => (false, member_id),
        _ => {
            return Err(fuz_http::invalid_input_params(
                "cell_member_list requires exactly one of list_id or member_id",
                Some(ERROR_CELL_MEMBER_LIST_REQUIRES_LIST_OR_MEMBER),
            ));
        }
    };
    validate_with_cells_limit(input.with_cells, input.limit, "cell_member_list")?;
    // A cursor is a position in the direction that minted it, named by its
    // tag: in the other it is no position, and refused.
    let grammar = if forward {
        &CELL_MEMBER_LIST_FORWARD_CURSOR_GRAMMAR
    } else {
        &CELL_MEMBER_LIST_REVERSE_CURSOR_GRAMMAR
    };
    let after = relation_list_cursor_in_direction(cursor, "cell_member_list", grammar)?;
    let caller = CellCaller::new(auth);
    // one past the page, to learn whether a next one exists
    let fetch = Some(limit + 1);
    let page_size = usize::try_from(limit).unwrap_or(0);
    let tag = grammar.tags[0];
    let (page, far_ends) = if forward {
        // Forward: gate on view of the list, then page the viewable member cells.
        let list = require_viewable_cell_optional_auth(client, auth, end_id)
            .await?
            .cell;
        let rows = query_cell_member_list_for_list(
            client,
            &caller,
            list.id,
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
            .map_err(|e| fuz_http::internal_error_with_source("cell_member_list page", &e))?;
        let far_ends: Vec<Uuid> = page.items.iter().map(|m| m.member_id).collect();
        (page, far_ends)
    } else {
        // Reverse: 2-layer authz. Gate on view of the member cell, then page the
        // members whose list is viewable — in SQL before the limit, so hidden
        // lists never crowd out visible ones.
        let member = require_viewable_cell_optional_auth(client, auth, end_id)
            .await?
            .cell;
        let rows =
            query_cell_member_list_for_member(client, &caller, member.id, fetch, after.as_ref())
                .await
                .map_err(|e| map_cell_error(e, false))?;
        let page = to_list_page_natural(rows, page_size, tag, ListPageNaturalKind::Position)
            .map_err(|e| fuz_http::internal_error_with_source("cell_member_list page", &e))?;
        let far_ends: Vec<Uuid> = page.items.iter().map(|m| m.list_id).collect();
        (page, far_ends)
    };
    let items = page
        .items
        .iter()
        .map(member_to_value)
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

/// Build the four `cell_member_*` [`ActionSpec`]s.
///
/// Concatenated into the cell spec set by `build_cell_spec_set`. `insert` /
/// `move` / `remove` carry side effects and require an authenticated actor;
/// `list` is a public read (the view predicate filters each page in SQL).
#[must_use]
pub fn build_cell_member_spec_set() -> Vec<ActionSpec> {
    vec![
        ActionSpec::with_side_effects(
            "cell_member_insert",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellMemberInsertInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_member_insert(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("list_id", IdAccess::Edit), ("member_id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            "cell_member_move",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellMemberMoveInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_member_move(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("list_id", IdAccess::Edit)]),
        ActionSpec::with_side_effects(
            "cell_member_remove",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellMemberRemoveInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_member_remove(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("list_id", IdAccess::Edit)]),
        ActionSpec::read_only(
            "cell_member_list",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(|params, ctx| {
                    Box::pin(async move {
                        let input: CellMemberListInput =
                            parse_strict_params_allowing_null(params, RELATION_LIST_NULLABLE)?;
                        fuz_db::action_db_call!(ctx, handle_member_list(ctx.auth.actor(), input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Ip)
        .with_id_access(&[("list_id", IdAccess::View), ("member_id", IdAccess::View)]),
    ]
}
