//! Cell-audit RPC handler + [`build_cell_audit_spec_set`].
//!
//! One verb (`cell_audit_list`) — the per-cell audit timeline. Returns a page
//! of the audit rows referencing the cell on any cell-domain metadata key,
//! newest first, narrowed to the `CellAuditEventJson` wire shape (no `ip`, no
//! `metadata`, no account join). Mirrors the TS `cell_audit_actions.ts`.
//!
//! **Paged by keyset.** `seq_before` (exclusive) is the cursor and `limit`
//! the page size ([`CELL_AUDIT_LIST_LIMIT_DEFAULT`] when omitted, at most
//! [`CELL_AUDIT_LIST_LIMIT_MAX`]); the output carries no cursor, so a caller
//! pages on with the last event's `seq`. Anyone who can emit audit rows
//! naming a cell can bury its older rows under newer ones, so the whole
//! timeline has to stay reachable rather than only its newest page. An
//! out-of-range `limit` or a `seq_before` below 1 is `invalid_params` with no
//! reason, as on the TS twin, ahead of the admin gate. Rate-limited per
//! account, which bounds how fast one account walks timelines.
//!
//! **Global admin only**, no cell level: the cell's owner doesn't read it
//! either. The timeline reveals who touched the cell, so everyone but a
//! global `admin` gets the `cell_not_found` 404 a missing id gets, as does an
//! admin naming a missing or deleted cell, the same shape as `cell_get`'s.

use deadpool_postgres::GenericClient;
use fuz_actions::action_handler;
use fuz_actions::action_spec::ActionSpec;
use fuz_auth::{
    AuthSpec, CredentialGate, IdAccess, IdAccessAdminGate, ROLE_ADMIN, RateLimitClass,
    RequestActorContext,
};
use fuz_http::{InputShape, JsonrpcError, parse_strict_params};
use serde_json::{Value, json};

use crate::cell_action_specs::{
    cell_not_found, map_cell_error, require_viewable_cell, validate_list_limit,
};
use fuz_cell::cell_audit_queries::query_audit_log_list_by_cell;
use fuz_cell::cell_audit_schema::{
    CELL_AUDIT_LIST_LIMIT_DEFAULT, CELL_AUDIT_LIST_LIMIT_MAX, CellAuditListInput,
};

/// Refuse a `seq_before` below 1 — the twin of its
/// `pipe(number, safe_integer, min_value(1))` (the decode already refused a
/// fraction and anything past `Number.MAX_SAFE_INTEGER`). `seq` starts at 1,
/// so a cursor of 1 is a valid, empty last page.
fn validate_seq_before(seq_before: Option<i64>) -> Result<(), JsonrpcError> {
    if seq_before.is_some_and(|n| n < 1) {
        return Err(fuz_http::invalid_input_params(
            "cell_audit_list seq_before must be at least 1",
            None,
        ));
    }
    Ok(())
}

async fn handle_audit_list<C: GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    input: CellAuditListInput,
) -> Result<Value, JsonrpcError> {
    // Global admin only: a non-admin gets the 404 a missing id gets, before
    // any read, so the answer can't differ by what the caller holds on the
    // cell. An admin views every live cell, so the read is the miss check: a
    // missing or deleted id is that same 404.
    if !auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(cell_not_found());
    }
    let cell = require_viewable_cell(client, auth, input.cell_id)
        .await?
        .cell;
    let limit = input.limit.unwrap_or(CELL_AUDIT_LIST_LIMIT_DEFAULT);
    let rows = query_audit_log_list_by_cell(client, cell.id, input.seq_before, limit)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let events = rows
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<Value>, _>>()
        .map_err(|e| fuz_http::internal_error_with_source("cell audit serialize failed", &e))?;
    Ok(json!({ "events": events }))
}

/// Build the one `cell_audit_list` [`ActionSpec`].
///
/// Concatenated into the cell spec set by `build_cell_spec_set`. Read-only;
/// requires an authenticated actor (the global admin gate runs in the
/// handler, masked as the 404 a missing id gets) and carries
/// [`RateLimitClass::Account`], bounding how fast one account walks timelines
/// page by page.
#[must_use]
pub fn build_cell_audit_spec_set() -> Vec<ActionSpec> {
    vec![
        ActionSpec::read_only(
            "cell_audit_list",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                action_handler(move |params, ctx| {
                    Box::pin(async move {
                        let input: CellAuditListInput = parse_strict_params(params)?;
                        // the twin's schema step: bounds refuse ahead of every
                        // lookup, the admin gate's 404 included
                        validate_list_limit(
                            input.limit,
                            CELL_AUDIT_LIST_LIMIT_MAX,
                            "cell_audit_list",
                        )?;
                        validate_seq_before(input.seq_before)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call!(ctx, handle_audit_list(auth, input))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        .with_id_access(&[("cell_id", IdAccess::Admin(IdAccessAdminGate::Field))]),
    ]
}
