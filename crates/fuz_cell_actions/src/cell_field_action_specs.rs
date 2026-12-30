//! Cell-field RPC handlers + [`build_cell_field_spec_set`].
//!
//! Three verbs (`cell_field_set` / `cell_field_remove` / `cell_field_find`)
//! bound to canonical [`ActionSpec`]s, concatenated into the cell spec set
//! by `build_cell_spec_set`.
//!
//! - `set` — admin / owner / editor-grant on `source` may set; `target`
//!   must be view-admitted (so a caller can't link to a cell they couldn't
//!   otherwise see). Idempotent UPSERT on `(source_id, name)`.
//! - `remove` — admin / owner / editor-grant on `source`. Idempotent, and
//!   reaches any field: `removed` reports the name is set even when its
//!   target is hidden (never the target), so an editor can clear a field
//!   pointing at a cell they can't view. The target cell is untouched.
//! - `find` — bidirectional, either direction a keyset page
//!   (`fuz_db::find_page`) of up to `limit`
//!   ([`CELL_RELATION_FIND_LIMIT_DEFAULT`] when omitted) fields whose other
//!   end the caller may view — the view predicate runs in SQL, before the
//!   limit — with each still viewable far end's cell once on `with_cells`.
//!   Forward (`source_id`) gates on view of `source`, then pages the fields
//!   whose target is viewable (strict target-visibility). Reverse
//!   (`target_id`) gates on view of `target`, then pages the fields whose
//!   source is viewable.
//!
//! All paths 404-mask on cell-miss / tier-denial — every cell gate here is
//! one of `cell_action_specs`' shared helpers (`lock_editable_cell`, the
//! edit gate and the row lock; `require_link_end_viewable`, a link's far end
//! read under that lock; `require_viewable_cell_optional_auth`), each masking
//! a miss and its own tier's denial alike. `set` / `remove` emit `cell_field_set` /
//! `cell_field_remove` audit events in-tx with the mutation. Mirrors the TS
//! `cell_field_actions.ts`.
//!
//! A field is its source's content: a `set`, and a `remove` that removes a
//! field, move the source's `revision`, `updated_at` and `updated_by`, under
//! the source's row lock. Both answer the source's `revision` as they leave it,
//! the next `expected_revision` of a client that sent one.

use deadpool_postgres::GenericClient;
use fuz_actions::action_context::ActionContext;
use fuz_actions::action_handler;
use fuz_actions::action_spec::ActionSpec;
use fuz_auth::{
    AuditEventType, AuthSpec, CredentialGate, IdAccess, RateLimitClass, RequestActorContext,
};
use fuz_http::{InputShape, JsonrpcError, parse_strict_params, parse_strict_params_allowing_null};
use serde_json::{Value, json};

use crate::cell_action_specs::{
    CELL_RELATION_FIND_LIMIT_DEFAULT, CELL_RELATION_FIND_LIMIT_MAX, bump_cell_revision,
    emit_cell_audit, far_end_cells, lock_editable_cell, map_cell_error, parse_relation_find_cursor,
    relation_find_cursor_in_direction, require_link_end_viewable,
    require_viewable_cell_optional_auth, validate_find_limit, validate_with_cells_limit,
};
use fuz_cell::cell_access_sql::CellCaller;
use fuz_cell::cell_field_queries::{
    query_cell_field_find_for_source, query_cell_field_find_for_target, query_cell_field_remove,
    query_cell_field_set,
};
use fuz_cell::cell_field_schema::{
    CELL_FIELD_FIND_FORWARD_CURSOR_GRAMMAR, CELL_FIELD_FIND_REVERSE_CURSOR_GRAMMAR,
    CellFieldFindInput, CellFieldRemoveInput, CellFieldRow, CellFieldSetInput, is_valid_field_name,
};
use fuz_cell::cell_queries::CellForCaller;
use fuz_db::find_page::{FindPageNaturalKind, FindPageNaturalPosition, to_find_page_natural};
use uuid::Uuid;

// -- Error reasons (mirror TS `cell_field_action_specs.ts`) -----------------

/// `cell_field_find` got neither `source_id` nor `target_id` (or both).
pub const ERROR_CELL_FIELD_FIND_REQUIRES_SOURCE_OR_TARGET: &str =
    "cell_field_find_requires_source_or_target";

/// `cell_field_find` keys whose TS twin is `optional(nullable(…))`: a `null`
/// `cursor` is the first page, as an absent one is.
const RELATION_FIND_NULLABLE: &[&str] = &["cursor"];

// -- Helpers ----------------------------------------------------------------

/// Reject a field name outside the `snake_case` grammar (mirrors the TS
/// `CellFieldName` brand). Validated before any fetch so a bad name can't
/// probe cell existence.
pub(crate) fn validate_field_name(name: &str) -> Result<(), JsonrpcError> {
    if is_valid_field_name(name) {
        return Ok(());
    }
    Err(fuz_http::invalid_input_params(
        "cell field name must match ^[a-z][a-z0-9_]{0,63}$",
        None,
    ))
}

/// Serialize a field row to its `CellFieldJson` wire value.
fn field_to_value(row: &CellFieldRow) -> Result<Value, JsonrpcError> {
    serde_json::to_value(row)
        .map_err(|e| fuz_http::internal_error_with_source("cell field serialize failed", &e))
}

// -- Handlers ---------------------------------------------------------------

async fn handle_field_set<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellFieldSetInput,
) -> Result<Value, JsonrpcError> {
    validate_field_name(&input.name)?;
    // A field is the source's content: the source gated on edit and written
    // under its row lock, moving its revision and stamps.
    lock_editable_cell(client, auth, input.source_id, input.expected_revision).await?;
    // Target must be view-admitted, read under the source's lock — otherwise a
    // caller could probe for the existence of private cells by pointing a
    // field at them.
    require_link_end_viewable(client, auth, input.target_id).await?;
    let metadata =
        json!({ "source_id": input.source_id, "name": input.name, "target_id": input.target_id });
    let row = query_cell_field_set(client, input.source_id, &input.name, input.target_id)
        .await
        .map_err(map_cell_error)?;
    let revision = bump_cell_revision(client, auth, input.source_id).await?;
    emit_cell_audit(ctx, client, auth, AuditEventType::CellFieldSet, metadata).await?;
    Ok(json!({ "field": field_to_value(&row)?, "revision": revision }))
}

async fn handle_field_remove<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellFieldRemoveInput,
) -> Result<Value, JsonrpcError> {
    validate_field_name(&input.name)?;
    let CellForCaller { cell: source, .. } =
        lock_editable_cell(client, auth, input.source_id, input.expected_revision).await?;
    let removed = query_cell_field_remove(client, input.source_id, &input.name)
        .await
        .map_err(map_cell_error)?;
    // Only a remove that removed a field changed the source's content.
    let mut revision = source.revision;
    if let Some(row) = &removed {
        revision = bump_cell_revision(client, auth, input.source_id).await?;
        emit_cell_audit(
            ctx,
            client,
            auth,
            AuditEventType::CellFieldRemove,
            json!({ "source_id": row.source_id, "name": row.name, "target_id": row.target_id }),
        )
        .await?;
    }
    Ok(json!({ "ok": true, "removed": removed.is_some(), "revision": revision }))
}

async fn handle_field_find<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellFieldFindInput,
) -> Result<Value, JsonrpcError> {
    validate_find_limit(input.limit, CELL_RELATION_FIND_LIMIT_MAX, "cell_field_find")?;
    let limit = input.limit.unwrap_or(CELL_RELATION_FIND_LIMIT_DEFAULT);
    // The cursor's grammar, either direction's, as the twin's schema holds it
    // — last of its checks, `cursor` being its last field.
    let cursor = parse_relation_find_cursor(
        input.cursor.as_ref(),
        "cell_field_find",
        [
            &CELL_FIELD_FIND_FORWARD_CURSOR_GRAMMAR,
            &CELL_FIELD_FIND_REVERSE_CURSOR_GRAMMAR,
        ],
    )?;
    // Exactly one endpoint — after the checks the TS twin's schema makes, as
    // its handler guard runs after them.
    let (forward, end_id) = match (input.source_id, input.target_id) {
        (Some(source_id), None) => (true, source_id),
        (None, Some(target_id)) => (false, target_id),
        _ => {
            return Err(fuz_http::invalid_input_params(
                "cell_field_find requires exactly one of source_id or target_id",
                Some(ERROR_CELL_FIELD_FIND_REQUIRES_SOURCE_OR_TARGET),
            ));
        }
    };
    validate_with_cells_limit(input.with_cells, input.limit, "cell_field_find")?;
    // A cursor is a position in the direction that minted it, named by its
    // tag: in the other it is no position, and refused.
    let grammar = if forward {
        &CELL_FIELD_FIND_FORWARD_CURSOR_GRAMMAR
    } else {
        &CELL_FIELD_FIND_REVERSE_CURSOR_GRAMMAR
    };
    let after = relation_find_cursor_in_direction(cursor, "cell_field_find", grammar)?;
    let caller = CellCaller::new(auth);
    // one past the page, to learn whether a next one exists
    let fetch = Some(limit + 1);
    let page_size = usize::try_from(limit).unwrap_or(0);
    let tag = grammar.tags[0];
    let (page, far_ends) = if forward {
        // Forward: gate on view of `source`, then page the viewable targets.
        let source = require_viewable_cell_optional_auth(client, auth, end_id)
            .await?
            .cell;
        let rows = query_cell_field_find_for_source(
            client,
            &caller,
            source.id,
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
                    key: row.name.clone(),
                };
                (row, position)
            })
            .collect();
        let page = to_find_page_natural(rows, page_size, tag, FindPageNaturalKind::Name)
            .map_err(|e| fuz_http::internal_error_with_source("cell_field_find page", &e))?;
        let far_ends: Vec<Uuid> = page.rows.iter().map(|f| f.target_id).collect();
        (page, far_ends)
    } else {
        // Reverse: 2-layer authz. Gate on view of target, then page the
        // fields whose source is viewable — in SQL before the limit, so
        // hidden sources never crowd out visible ones.
        let target = require_viewable_cell_optional_auth(client, auth, end_id)
            .await?
            .cell;
        let rows =
            query_cell_field_find_for_target(client, &caller, target.id, fetch, after.as_ref())
                .await
                .map_err(map_cell_error)?;
        let page = to_find_page_natural(rows, page_size, tag, FindPageNaturalKind::Name)
            .map_err(|e| fuz_http::internal_error_with_source("cell_field_find page", &e))?;
        let far_ends: Vec<Uuid> = page.rows.iter().map(|f| f.source_id).collect();
        (page, far_ends)
    };
    let rows = page
        .rows
        .iter()
        .map(field_to_value)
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

/// Build the three `cell_field_*` [`ActionSpec`]s.
///
/// Concatenated into the cell spec set by `build_cell_spec_set`. `set` /
/// `remove` carry side effects and require an authenticated actor; `find`
/// is a public read (the view predicate filters each page in SQL).
#[must_use]
pub fn build_cell_field_spec_set() -> Vec<ActionSpec> {
    vec![
        ActionSpec::with_side_effects(
            "cell_field_set",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellFieldSetInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_field_set(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("source_id", IdAccess::Edit), ("target_id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            "cell_field_remove",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellFieldRemoveInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_field_remove(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("source_id", IdAccess::Edit)]),
        ActionSpec::read_only(
            "cell_field_find",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(|params, ctx| {
                    Box::pin(async move {
                        let input: CellFieldFindInput =
                            parse_strict_params_allowing_null(params, RELATION_FIND_NULLABLE)?;
                        fuz_db::action_db_call!(ctx, handle_field_find(ctx.auth.actor(), input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Ip)
        .with_id_access(&[("source_id", IdAccess::View), ("target_id", IdAccess::View)]),
    ]
}
