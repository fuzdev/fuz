//! Cell-field RPC handlers + [`build_cell_field_spec_set`].
//!
//! Three verbs (`cell_field_set` / `cell_field_delete` / `cell_field_list`)
//! bound to canonical [`ActionSpec`]s, concatenated into the cell spec set
//! by `build_cell_spec_set`.
//!
//! - `set` — admin / owner / editor-grant on `source` may set; `target`
//!   must be view-admitted (so a caller can't link to a cell they couldn't
//!   otherwise see). Idempotent UPSERT on `(source_id, name)`.
//! - `delete` — admin / owner / editor-grant on `source`. Idempotent, and
//!   reaches any field: `deleted` reports the name is set even when its
//!   target is hidden (never the target), so an editor can clear a field
//!   pointing at a cell they can't view.
//! - `list` — bidirectional, either direction a page of up to `limit`
//!   ([`CELL_RELATION_LIST_LIMIT_DEFAULT`] when omitted) fields whose other
//!   end the caller may view — the view predicate runs in SQL, before the
//!   limit. Forward (`source_id`) gates on `can_view_cell(source)`, then pages
//!   the fields whose target is viewable (strict target-visibility). Reverse
//!   (`target_id`) gates on `can_view_cell(target)`, then pages the fields
//!   whose source is viewable.
//!
//! All paths 404-mask on cell-miss / tier-denial — every cell gate here is
//! one of `cell_action_specs`' shared tier helpers
//! (`require_editable_cell` / `require_viewable_cell` /
//! `require_viewable_cell_optional_auth`), each masking a miss and its own
//! tier's denial alike. `set` / `delete` emit `cell_field_set` /
//! `cell_field_delete` audit events in-tx with the mutation. Mirrors the TS
//! `cell_field_actions.ts`.
//!
//! A field is its source's content: a `set`, and a `delete` that removes a
//! field, move the source's `revision` — or, on an `admitted` source whose
//! write needs review (`cell_edit_needs_review`), are staged in the caller's
//! proposal instead (the source untouched; the answer carries `proposal` in
//! place of `field`, a staged delete `deleted: false`), the audit row naming
//! the `proposal_id`.

use std::sync::Arc;

use deadpool_postgres::GenericClient;
use fuz_actions::action_context::ActionContext;
use fuz_actions::action_registry::ActionHandler;
use fuz_actions::action_spec::ActionSpec;
use fuz_auth::{
    AuditEventType, AuthSpec, CredentialGate, IdAccess, RateLimitClass, RequestActorContext,
};
use fuz_http::{InputShape, JsonrpcError, parse_strict_params};
use serde_json::{Value, json};

use crate::cell_action_specs::{
    CELL_RELATION_LIST_LIMIT_DEFAULT, CELL_RELATION_LIST_LIMIT_MAX, CellContributionAuthorize,
    ContentWrite, begin_content_write, bump_cell_revision, emit_cell_audit, map_cell_error,
    require_editable_cell, require_viewable_cell, require_viewable_cell_optional_auth,
    validate_list_limit,
};
use crate::cell_proposal_action_specs::{proposal_to_value, stage_proposal_op, with_proposal_id};
use fuz_cell::cell_field_queries::{
    query_cell_field_delete, query_cell_field_list_for_source, query_cell_field_list_for_target,
    query_cell_field_set,
};
use fuz_cell::cell_field_schema::{
    CellFieldDeleteInput, CellFieldListInput, CellFieldRow, CellFieldSetInput, is_valid_field_name,
};
use fuz_cell::cell_proposal_schema::{
    CellProposalFieldDeleteOp, CellProposalFieldSetOp, CellProposalOp,
};
use fuz_cell::cell_view_sql::CellViewer;

// -- Error reasons (mirror TS `cell_field_action_specs.ts`) -----------------

/// `cell_field_list` got neither `source_id` nor `target_id` (or both).
pub const ERROR_CELL_FIELD_LIST_REQUIRES_SOURCE_OR_TARGET: &str =
    "cell_field_list_requires_source_or_target";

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

/// Serialize a field row to its `FieldJson` wire value.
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
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<Value, JsonrpcError> {
    validate_field_name(&input.name)?;
    // Source must be editable.
    require_editable_cell(client, auth, input.source_id).await?;
    // Target must be view-admitted — otherwise a caller could probe for the
    // existence of private cells by pointing a field at them.
    require_viewable_cell(client, auth, input.target_id).await?;
    let metadata =
        json!({ "source_id": input.source_id, "name": input.name, "target_id": input.target_id });
    // A field is the source's content: written directly (moving the source's
    // revision), or staged for review on an admitted source.
    if let ContentWrite::Stage(source) =
        begin_content_write(client, &ctx.db, auth, input.source_id, None, authorizer).await?
    {
        let proposal = stage_proposal_op(
            client,
            auth,
            &source,
            CellProposalOp::CellFieldSet(CellProposalFieldSetOp {
                name: input.name,
                target_id: input.target_id,
            }),
        )
        .await?;
        emit_cell_audit(
            ctx,
            client,
            auth,
            AuditEventType::CellFieldSet,
            with_proposal_id(metadata, &proposal),
        )
        .await?;
        return Ok(json!({ "proposal": proposal_to_value(&proposal)? }));
    }
    let row = query_cell_field_set(client, input.source_id, &input.name, input.target_id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    bump_cell_revision(client, input.source_id).await?;
    emit_cell_audit(ctx, client, auth, AuditEventType::CellFieldSet, metadata).await?;
    Ok(json!({ "field": field_to_value(&row)? }))
}

async fn handle_field_delete<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellFieldDeleteInput,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<Value, JsonrpcError> {
    validate_field_name(&input.name)?;
    require_editable_cell(client, auth, input.source_id).await?;
    if let ContentWrite::Stage(source) =
        begin_content_write(client, &ctx.db, auth, input.source_id, None, authorizer).await?
    {
        // staged as asked: whether a row is there is the replay's question
        let name = input.name.clone();
        let proposal = stage_proposal_op(
            client,
            auth,
            &source,
            CellProposalOp::CellFieldDelete(CellProposalFieldDeleteOp { name: input.name }),
        )
        .await?;
        emit_cell_audit(
            ctx,
            client,
            auth,
            AuditEventType::CellFieldDelete,
            with_proposal_id(
                json!({ "source_id": input.source_id, "name": name }),
                &proposal,
            ),
        )
        .await?;
        return Ok(
            json!({ "ok": true, "deleted": false, "proposal": proposal_to_value(&proposal)? }),
        );
    }
    let deleted = query_cell_field_delete(client, input.source_id, &input.name)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    // Only a delete that removed a field changed the source's content.
    if let Some(row) = &deleted {
        bump_cell_revision(client, input.source_id).await?;
        emit_cell_audit(
            ctx,
            client,
            auth,
            AuditEventType::CellFieldDelete,
            json!({ "source_id": row.source_id, "name": row.name, "target_id": row.target_id }),
        )
        .await?;
    }
    Ok(json!({ "ok": true, "deleted": deleted.is_some() }))
}

async fn handle_field_list<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellFieldListInput,
) -> Result<Value, JsonrpcError> {
    validate_list_limit(input.limit, CELL_RELATION_LIST_LIMIT_MAX, "cell_field_list")?;
    let limit = input.limit.unwrap_or(CELL_RELATION_LIST_LIMIT_DEFAULT);
    // The forward cursor is a field name, so it takes the field-name grammar
    // — the twin declares `name_after` as `optional(CellFieldName)`, and a
    // cursor the grammar refuses can only have been hand-built.
    if let Some(name_after) = &input.name_after {
        validate_field_name(name_after)?;
    }
    // Exactly one endpoint — after the checks the TS twin's schema makes
    // (`limit`, the cursor grammar), as its handler guard runs after them.
    if input.source_id.is_some() == input.target_id.is_some() {
        return Err(fuz_http::invalid_input_params(
            "cell_field_list requires exactly one of source_id or target_id",
            Some(ERROR_CELL_FIELD_LIST_REQUIRES_SOURCE_OR_TARGET),
        ));
    }

    if let Some(source_id) = input.source_id {
        // Forward: gate on can_view_cell(source), then page the viewable targets.
        let source = require_viewable_cell_optional_auth(client, auth, source_id).await?;
        let rows = query_cell_field_list_for_source(
            client,
            &CellViewer::new(auth),
            source.id,
            Some(limit),
            input.name_after.as_deref(),
        )
        .await
        .map_err(|e| map_cell_error(e, false))?;
        let fields = rows
            .iter()
            .map(field_to_value)
            .collect::<Result<Vec<Value>, _>>()?;
        return Ok(json!({ "fields": fields }));
    }

    // Reverse: 2-layer authz. Gate on can_view_cell(target), then page the
    // fields whose source is viewable. The XOR check above guarantees
    // `target_id` is set here; the let-else is a lint-safe fallback rather
    // than an unwrap.
    let Some(target_id) = input.target_id else {
        return Err(fuz_http::invalid_input_params(
            "cell_field_list requires exactly one of source_id or target_id",
            Some(ERROR_CELL_FIELD_LIST_REQUIRES_SOURCE_OR_TARGET),
        ));
    };
    let target = require_viewable_cell_optional_auth(client, auth, target_id).await?;
    let rows =
        query_cell_field_list_for_target(client, &CellViewer::new(auth), target.id, Some(limit))
            .await
            .map_err(|e| map_cell_error(e, false))?;
    let fields = rows
        .iter()
        .map(field_to_value)
        .collect::<Result<Vec<Value>, _>>()?;
    Ok(json!({ "fields": fields }))
}

// -- Spec construction ------------------------------------------------------

/// Build the three `cell_field_*` [`ActionSpec`]s.
///
/// Concatenated into the cell spec set by `build_cell_spec_set`. `set` /
/// `delete` carry side effects and require an authenticated actor; `list`
/// is a public read (the view predicate filters each page in SQL).
/// `authorizer` is the [`CellContributionAuthorize`] the cell set mounts — a
/// field write is a content write on its source, so it decides whether the
/// write on an admitted source is staged for review.
#[must_use]
pub fn build_cell_field_spec_set(
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Vec<ActionSpec> {
    vec![
        ActionSpec::with_side_effects(
            "cell_field_set",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let authorizer = authorizer.cloned();
                let handler: ActionHandler = Arc::new(move |params, ctx| {
                    let authorizer = authorizer.clone();
                    Box::pin(async move {
                        let input: CellFieldSetInput = parse_strict_params(params)?;
                        let auth = ctx.auth.actor().ok_or_else(fuz_http::unauthenticated)?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_field_set(&ctx, auth, input, authorizer.as_ref())
                        )
                    })
                });
                handler
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("source_id", IdAccess::Edit), ("target_id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            "cell_field_delete",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let authorizer = authorizer.cloned();
                let handler: ActionHandler = Arc::new(move |params, ctx| {
                    let authorizer = authorizer.clone();
                    Box::pin(async move {
                        let input: CellFieldDeleteInput = parse_strict_params(params)?;
                        let auth = ctx.auth.actor().ok_or_else(fuz_http::unauthenticated)?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_field_delete(&ctx, auth, input, authorizer.as_ref())
                        )
                    })
                });
                handler
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("source_id", IdAccess::Edit)]),
        ActionSpec::read_only(
            "cell_field_list",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            {
                let handler: ActionHandler = Arc::new(|params, ctx| {
                    Box::pin(async move {
                        let input: CellFieldListInput = parse_strict_params(params)?;
                        fuz_db::action_db_call!(ctx, handle_field_list(ctx.auth.actor(), input))
                    })
                });
                handler
            },
        )
        .with_rate_limit(RateLimitClass::Ip)
        .with_id_access(&[("source_id", IdAccess::View), ("target_id", IdAccess::View)]),
    ]
}
