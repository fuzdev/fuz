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
//! reason, as on the TS twin, ahead of the manage gate. Rate-limited per
//! account, which bounds how fast one account walks timelines.
//!
//! **Manage-tier only** (`can_manage_cell` = admin / owner). The timeline
//! reveals who-touched-the-cell, so it is gated above `can_view_cell` —
//! viewers and editors get the IDOR-mask 404, same shape as `cell_get`.
//! A `cell_review` / `cell_proposal_review` row's `actor_id` is `null` unless
//! the caller reviews under the cell's governing root (a manager or a
//! moderator of it) or is a global admin: the owner reads the verdicts on the
//! timeline, not who gave them. A moderator's review authority unmasks
//! reviewers but grants no access: the gate stays manage-tier.

use std::sync::Arc;

use deadpool_postgres::GenericClient;
use fuz_actions::action_registry::ActionHandler;
use fuz_actions::action_spec::ActionSpec;
use fuz_auth::{
    AuditEventType, AuthSpec, CredentialGate, IdAccess, ROLE_ADMIN, RateLimitClass,
    RequestActorContext, RoleRegistry,
};
use fuz_http::{InputShape, JsonrpcError, parse_strict_params};
use serde_json::{Value, json};

use crate::cell_action_specs::{
    dispatch_db, load_governing_root, map_cell_error, require_manageable_cell, reviews_under_root,
    validate_list_limit,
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
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    // Manage-tier gate (admin / owner). Viewers + editors fall through to
    // the IDOR-mask 404 — the timeline is more sensitive than the content.
    let cell = require_manageable_cell(client, auth, input.cell_id).await?;
    let limit = input.limit.unwrap_or(CELL_AUDIT_LIST_LIMIT_DEFAULT);
    let mut rows = query_audit_log_list_by_cell(client, cell.id, input.seq_before, limit)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    // A review row names its reviewer only to the root's reviewers (a global
    // admin among them): the owner managing the cell reads the verdict on
    // the timeline, not who gave it — `cell_review_list`'s rule.
    let root = load_governing_root(client, &cell).await?;
    if reviews_under_root(auth, root.as_ref(), roles).is_none()
        && !auth.has_scoped_role(ROLE_ADMIN, None)
    {
        for row in &mut rows {
            if is_review_event(&row.event_type) {
                row.actor_id = None;
            }
        }
    }
    let events = rows
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<Value>, _>>()
        .map_err(|e| fuz_http::internal_error_with_source("cell audit serialize failed", &e))?;
    Ok(json!({ "events": events }))
}

/// Whether `event_type` records a reviewer's decision, whose `actor_id`
/// [`handle_audit_list`] hides from all but the root's reviewers.
fn is_review_event(event_type: &str) -> bool {
    event_type == AuditEventType::CellReview.as_str()
        || event_type == AuditEventType::CellProposalReview.as_str()
}

/// Build the one `cell_audit_list` [`ActionSpec`].
///
/// Concatenated into the cell spec set by `build_cell_spec_set`. Read-only;
/// requires an authenticated actor (manage-tier authz runs per-cell in the
/// handler) and carries [`RateLimitClass::Account`], bounding how fast one
/// account walks timelines page by page. `roles` is the registry
/// [`CellSpecSetOptions::roles`](crate::CellSpecSetOptions::roles) takes, for
/// the reviewer unmasking's moderator roles.
#[must_use]
pub fn build_cell_audit_spec_set(roles: Arc<RoleRegistry>) -> Vec<ActionSpec> {
    vec![
        ActionSpec::read_only(
            "cell_audit_list",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let handler: ActionHandler = Arc::new(move |params, ctx| {
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        let input: CellAuditListInput = parse_strict_params(params)?;
                        // the twin's schema step: bounds refuse ahead of every
                        // lookup, the manage gate's 404 included
                        validate_list_limit(
                            input.limit,
                            CELL_AUDIT_LIST_LIMIT_MAX,
                            "cell_audit_list",
                        )?;
                        validate_seq_before(input.seq_before)?;
                        let auth = ctx.auth.actor().ok_or_else(fuz_http::unauthenticated)?;
                        dispatch_db!(ctx, handle_audit_list(auth, input, &roles))
                    })
                });
                handler
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        .with_id_access(&[("cell_id", IdAccess::Manage)]),
    ]
}
