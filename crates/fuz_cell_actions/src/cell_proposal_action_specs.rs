//! Reviewed edits: proposal staging, the proposal verbs, and the review
//! record, + [`build_cell_proposal_spec_set`].
//!
//! **Staging.** A content write (`cell_update` touching more than
//! `visibility`, `cell_field_set` / `_delete` on the cell, `cell_item_insert`
//! / `_delete` / `_move` under it) on an `admitted` contribution that needs
//! review (`cell_edit_needs_review`) leaves the live cell untouched: the verb
//! stages its op into the caller's one open proposal for that cell
//! (`stage_proposal_op`) — opening it at the cell's `revision`
//! (`base_revision`), or appending and moving the proposal's own `revision`
//! — and answers with the `proposal`. Writes on an unreviewed, `pending`, or
//! `rejected` cell, and writes that need no review, stay direct.
//!
//! **The verbs.** `cell_proposal_list` (the caller's own, every one under a
//! root it reviews, all for an admin), `cell_proposal_withdraw` (its author
//! only), `cell_proposal_review` (the governing root's reviewer — its
//! manager or a moderator of it, the authority `cell_review` takes — admits
//! or rejects, a moderator never on a proposal or contribution its account
//! authored; the review outcome over
//! the proposal's decisions applies it, rejects it, or leaves it open), and
//! `cell_review_list` (a cell's decisions with their reasons).
//!
//! **The apply.** An admitted proposal replays each op on the cell in the
//! request transaction, under the cell's row lock, through the same query
//! functions and checks the direct verbs run — as its author: the author's
//! edit authority on the cell, the data validator, ref possession against
//! the author's holdings, the far endpoint's view check, the item slot rules —
//! and moves the cell's `revision` once for the whole apply. Any op failing
//! rolls everything back: **409** `cell_proposal_conflict`, `data.op_index`
//! the failing op and `data.op_reason` its own refusal's reason.
//!
//! Mirrors the TS `cell_proposal_actions.ts`.

use std::sync::Arc;

use deadpool_postgres::GenericClient;
use fuz_actions::action_context::ActionContext;
use fuz_actions::action_registry::ActionHandler;
use fuz_actions::action_spec::ActionSpec;
use fuz_auth::role_grant_offer_queries::query_actor_authority_context;
use fuz_auth::{
    AuditEventType, AuthSpec, CredentialGate, IdAccess, IdAccessGrain, ROLE_ADMIN, RateLimitClass,
    RequestActorContext, RoleRegistry,
};
use fuz_cell::cell_authz::{RootReviewer, can_edit_cell, can_manage_cell};
use fuz_cell::cell_field_queries::{query_cell_field_delete, query_cell_field_set};
use fuz_cell::cell_grant_queries::query_cell_grant_list_for_cell;
use fuz_cell::cell_item_queries::{
    query_cell_item_delete, query_cell_item_insert, query_cell_item_move,
};
use fuz_cell::cell_proposal_queries::{
    CellProposalListParams, CellProposalOpen, query_cell_proposal_amend, query_cell_proposal_end,
    query_cell_proposal_get, query_cell_proposal_list, query_cell_proposal_lock,
    query_cell_proposal_lock_open, query_cell_proposal_open,
};
use fuz_cell::cell_proposal_schema::{
    CELL_PROPOSAL_OPS_MAX, CellProposalFieldDeleteOp, CellProposalFieldSetOp,
    CellProposalItemDeleteOp, CellProposalItemInsertOp, CellProposalListInput, CellProposalOp,
    CellProposalReviewInput, CellProposalRow, CellProposalState, CellProposalWithdrawInput,
};
use fuz_cell::cell_queries::{
    query_cell_bump_revision, query_cell_get, query_cell_lock_for_write, query_cell_update,
};
use fuz_cell::cell_review_queries::{
    CellReviewDecisionCreate, query_cell_review_decision_create, query_cell_review_decision_list,
    query_cell_review_decisions_ending_with,
};
use fuz_cell::cell_review_schema::{
    CELL_REVIEW_LIST_LIMIT_DEFAULT, CELL_REVIEW_LIST_LIMIT_MAX, CellReviewListInput,
};
use fuz_cell::cell_schema::CellData;
use fuz_cell::cell_schema::{CellReviewState, CellRow};
use fuz_cell::cell_view_sql::CellViewer;
use fuz_cell::error::CellError;
use fuz_db::{PgErrorKind, classify_pg_error};
use fuz_http::{InputShape, JsonrpcError, parse_strict_params};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cell_action_specs::{
    CellContributionAuthorize, CellDataValidator, CellReviewOutcomeInput, CellReviewTarget,
    ERROR_CELL_REVIEW_FORBIDDEN, admit_viewable_or_stewarded_cell, authored_by_caller_account,
    cell_if_readable, cell_not_found, cell_review_own_contribution, decision_to_value,
    emit_cell_audit, load_governing_root, load_grants_if_authed, map_cell_error,
    reconfirm_review_authority, reject_kind_in_data, require_viewable_cell,
    resolve_cell_review_outcome, review_reason, reviews_under_root, validate_list_limit,
    validate_list_offset,
};
use crate::cell_field_action_specs::validate_field_name;
use crate::cell_item_action_specs::{map_item_write_error, validate_position};
use crate::cell_ref_admission::require_new_refs_held;

// -- Error reasons (mirror TS `auth/cell_action_specs.ts`) ------------------

/// A `proposal_id` names no proposal the caller may see — the IDOR mask, a
/// **404**.
///
/// Seen by its author and its root's reviewers; a soft-deleted cell's
/// proposals by no one. Also `cell_proposal_withdraw`'s answer to anyone but
/// the author.
pub const ERROR_CELL_PROPOSAL_NOT_FOUND: &str = "cell_proposal_not_found";

/// A withdraw or review of a proposal that is no longer `open` (applied,
/// rejected, or withdrawn). A **409**.
pub const ERROR_CELL_PROPOSAL_NOT_OPEN: &str = "cell_proposal_not_open";

/// `cell_proposal_review`'s `expected_revision` is not the proposal's
/// `revision`: its author amended it after the reviewer read it. A **409**;
/// the reviewer re-reads it.
pub const ERROR_CELL_PROPOSAL_STALE: &str = "cell_proposal_stale";

/// An admit of a proposal whose cell's `revision` is no longer its
/// `base_revision`.
///
/// The live cell moved since the proposal opened. A **409**, strict — the author withdraws and proposes again on the cell as it is.
pub const ERROR_CELL_PROPOSAL_BASE_STALE: &str = "cell_proposal_base_stale";

/// An admitted proposal's replay failed at one op; nothing was applied.
///
/// A **409** whose `data` carries `op_index` (the failing op's index in `ops`)
/// and `op_reason`, a string: that op's own refusal reason, else its refusal
/// message when it carried none; `invalid_params` for a stored op that no
/// longer decodes or parses.
pub const ERROR_CELL_PROPOSAL_CONFLICT: &str = "cell_proposal_conflict";

/// A staged write would take the caller's open proposal past
/// [`CELL_PROPOSAL_OPS_MAX`] ops. A **409**; the author withdraws it or waits
/// for its review.
pub const ERROR_CELL_PROPOSAL_OPS_LIMIT: &str = "cell_proposal_ops_limit";

/// An admitted proposal's author no longer edits its cell. A **409**.
///
/// The author's account is gone, or the authority it staged under (an
/// editor grant, a role) has ended: nothing applies and the proposal stays
/// open (a reject still decides it).
pub const ERROR_CELL_PROPOSAL_AUTHOR_FORBIDDEN: &str = "cell_proposal_author_forbidden";

fn proposal_not_found() -> JsonrpcError {
    fuz_http::not_found("cell_proposal", Some(ERROR_CELL_PROPOSAL_NOT_FOUND))
}

fn proposal_not_open() -> JsonrpcError {
    fuz_http::conflict("proposal is not open", Some(ERROR_CELL_PROPOSAL_NOT_OPEN))
}

/// Serialize a proposal to its `CellProposalJson` wire value.
pub(crate) fn proposal_to_value(row: &CellProposalRow) -> Result<Value, JsonrpcError> {
    serde_json::to_value(row)
        .map_err(|e| fuz_http::internal_error_with_source("proposal serialize failed", &e))
}

/// Add `proposal_id` to a staged write's audit `metadata` (an object).
pub(crate) fn with_proposal_id(mut metadata: Value, proposal: &CellProposalRow) -> Value {
    if let Value::Object(map) = &mut metadata {
        map.insert("proposal_id".to_owned(), json!(proposal.id));
    }
    metadata
}

// -- Staging ----------------------------------------------------------------

/// Stage `op` into `auth`'s open proposal for `cell` — `cell` as
/// `begin_content_write` locked it, so two stagers on one cell take turns at
/// its row and the open-proposal read here is the one this write amends.
///
/// Opens one at the cell's `revision` (`base_revision`) when the author has
/// none open, else appends `op` and moves the proposal's `revision`. A
/// proposal already holding [`CELL_PROPOSAL_OPS_MAX`] ops refuses the write,
/// **409** `cell_proposal_ops_limit`.
pub(crate) async fn stage_proposal_op<C: GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell: &CellRow,
    op: CellProposalOp,
) -> Result<CellProposalRow, JsonrpcError> {
    // a reviewed cell is a contribution, so it carries its governing root;
    // staging is reached only there, and anything else is the 404 mask
    let Some(root_id) = cell.root_id else {
        return Err(cell_not_found());
    };
    let op = serde_json::to_value(&op)
        .map_err(|e| fuz_http::internal_error_with_source("cell proposal op encode failed", &e))?;
    let open = query_cell_proposal_lock_open(client, cell.id, auth.actor.id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let proposal = if let Some(open) = open {
        if open.ops.len() >= CELL_PROPOSAL_OPS_MAX {
            return Err(fuz_http::conflict(
                &format!("a cell proposal holds at most {CELL_PROPOSAL_OPS_MAX} ops"),
                Some(ERROR_CELL_PROPOSAL_OPS_LIMIT),
            ));
        }
        let mut ops = open.ops;
        ops.push(op);
        query_cell_proposal_amend(client, open.id, &ops)
            .await
            .map_err(|e| map_cell_error(e, false))?
            .ok_or_else(proposal_not_open)?
    } else {
        query_cell_proposal_open(
            client,
            CellProposalOpen {
                cell_id: cell.id,
                root_id,
                created_by: auth.actor.id,
                base_revision: cell.revision,
                op: &op,
            },
        )
        .await
        .map_err(|e| map_cell_error(e, false))?
    };
    Ok(proposal)
}

// -- The apply --------------------------------------------------------------

/// The `cell_proposal_conflict` refusal for the op at `index`, carrying that
/// op's own refusal reason (its `data.reason`, else its message). An internal
/// error is no op refusal and passes through unchanged.
fn proposal_conflict(index: usize, cause: JsonrpcError) -> JsonrpcError {
    if cause.code == fuz_http::JsonrpcErrorCode::InternalError {
        return cause;
    }
    let op_reason = cause
        .data
        .as_ref()
        .and_then(|data| data.get("reason"))
        .and_then(Value::as_str)
        .map_or_else(|| cause.message.clone(), str::to_owned);
    JsonrpcError {
        data: Some(json!({
            "reason": ERROR_CELL_PROPOSAL_CONFLICT,
            "op_index": index,
            "op_reason": op_reason,
        })),
        ..fuz_http::conflict("a proposal op failed on replay; nothing was applied", None)
    }
}

/// A replayed relation write's driver failure: a position collision is
/// `cell_item_position_taken`, a foreign key to a cell gone since staging
/// (a purged target or child) `cell_not_found`, as the twin maps them.
fn map_replay_write_error(err: CellError) -> JsonrpcError {
    if let CellError::Db(e) = &err
        && classify_pg_error(e) == PgErrorKind::ForeignKeyViolation
    {
        return cell_not_found();
    }
    map_item_write_error(err)
}

/// The `op_reason` of a staged op that no longer decodes or parses — the
/// reason the twin's re-parse answers with.
const INVALID_PARAMS_REASON: &str = "invalid_params";

/// A stored op that no longer decodes, or whose input no longer passes its
/// verb's input checks: its `op_reason` is `invalid_params`, as the twin's
/// re-parse answers.
fn invalid_staged_op(message: &str) -> JsonrpcError {
    fuz_http::invalid_params(message, Some(INVALID_PARAMS_REASON))
}

/// The input checks a staged op's verb runs on its wire input, rerun on the
/// stored op: any failure is [`invalid_staged_op`].
fn check_staged_op_input(op: &CellProposalOp) -> Result<(), JsonrpcError> {
    let parses = match op {
        CellProposalOp::CellUpdate(op) => CellData::try_from(op.data.clone()).is_ok(),
        CellProposalOp::CellFieldSet(CellProposalFieldSetOp { name, .. })
        | CellProposalOp::CellFieldDelete(CellProposalFieldDeleteOp { name }) => {
            validate_field_name(name).is_ok()
        }
        CellProposalOp::CellItemInsert(CellProposalItemInsertOp { position, .. })
        | CellProposalOp::CellItemDelete(CellProposalItemDeleteOp { position }) => {
            validate_position(position).is_ok()
        }
        CellProposalOp::CellItemMove(op) => {
            validate_position(&op.position).is_ok() && validate_position(&op.new_position).is_ok()
        }
    };
    if parses {
        Ok(())
    } else {
        Err(invalid_staged_op("a staged op no longer parses"))
    }
}

/// Replay one stored op on `cell` as `author`: decode it (a malformed op is
/// [`invalid_staged_op`]), rerun its verb's input checks, then the direct
/// verb's checks and query, moving no revision.
async fn apply_proposal_op<C: GenericClient + ?Sized>(
    client: &C,
    author: &RequestActorContext,
    cell: &CellRow,
    raw: &Value,
    validator: Option<&CellDataValidator>,
) -> Result<(), JsonrpcError> {
    let op: CellProposalOp = serde_json::from_value(raw.clone())
        .map_err(|_| invalid_staged_op("a staged op is malformed"))?;
    check_staged_op_input(&op)?;
    match &op {
        CellProposalOp::CellUpdate(op) => {
            reject_kind_in_data(&op.data)?;
            if let Some(validate) = validator {
                validate(cell.kind.as_deref(), &op.data)?;
            }
            require_new_refs_held(client, author, cell.refs.as_deref(), &op.data).await?;
            query_cell_update(
                client,
                cell.id,
                Some(&op.data),
                None,
                None,
                Some(Some(author.actor.id)),
                false,
            )
            .await
            .map_err(|e| map_cell_error(e, false))?
            .ok_or_else(cell_not_found)?;
        }
        CellProposalOp::CellFieldSet(op) => {
            require_viewable_cell(client, author, op.target_id).await?;
            query_cell_field_set(client, cell.id, &op.name, op.target_id)
                .await
                .map_err(map_replay_write_error)?;
        }
        CellProposalOp::CellFieldDelete(op) => {
            // a field already gone is the delete's end state: nothing to do
            query_cell_field_delete(client, cell.id, &op.name)
                .await
                .map_err(|e| map_cell_error(e, false))?;
        }
        CellProposalOp::CellItemInsert(op) => {
            require_viewable_cell(client, author, op.child_id).await?;
            query_cell_item_insert(client, cell.id, &op.position, op.child_id)
                .await
                .map_err(map_replay_write_error)?;
        }
        CellProposalOp::CellItemDelete(op) => {
            query_cell_item_delete(client, cell.id, &op.position)
                .await
                .map_err(|e| map_cell_error(e, false))?;
        }
        CellProposalOp::CellItemMove(op) => {
            let moved = query_cell_item_move(
                client,
                &CellViewer::new(Some(author)),
                cell.id,
                &op.position,
                &op.new_position,
            )
            .await
            .map_err(map_item_write_error)?;
            if moved.is_none() {
                return Err(fuz_http::not_found(
                    "cell_item",
                    Some(crate::cell_action_specs::ERROR_CELL_NOT_FOUND),
                ));
            }
        }
    }
    Ok(())
}

/// The proposal's author as a request context — a live actor on a live
/// account, its active role grants — while it still edits `cell`
/// ([`can_edit_cell`] over the cell's grants, read now under the cell's row
/// lock), else **409** [`ERROR_CELL_PROPOSAL_AUTHOR_FORBIDDEN`].
async fn require_author_edits<C: GenericClient + ?Sized>(
    client: &C,
    cell: &CellRow,
    proposal: &CellProposalRow,
) -> Result<RequestActorContext, JsonrpcError> {
    let author = query_actor_authority_context(client, proposal.created_by)
        .await
        .map_err(|e| fuz_http::internal_error_with_source("proposal author read failed", &e))?;
    let grants = query_cell_grant_list_for_cell(client, cell.id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    author
        .filter(|author| can_edit_cell(Some(author), cell, Some(&grants)))
        .ok_or_else(|| {
            fuz_http::conflict(
                "the proposal's author can no longer edit the cell",
                Some(ERROR_CELL_PROPOSAL_AUTHOR_FORBIDDEN),
            )
        })
}

/// Apply an admitted proposal to `cell` (locked by the caller): every op
/// replayed as the proposal's author, then one `revision` bump. Returns the
/// cell as the apply leaves it.
///
/// First the author's edit authority, read now under the cell's row lock: a
/// live author whose [`can_edit_cell`] still admits the cell, else **409**
/// [`ERROR_CELL_PROPOSAL_AUTHOR_FORBIDDEN`]. Then every op's checks read the
/// author's current role grants (each op's target or child must be one the
/// author views).
async fn apply_proposal<C: GenericClient + ?Sized>(
    client: &C,
    cell: &CellRow,
    proposal: &CellProposalRow,
    validator: Option<&CellDataValidator>,
) -> Result<CellRow, JsonrpcError> {
    let author = require_author_edits(client, cell, proposal).await?;
    for (index, op) in proposal.ops.iter().enumerate() {
        // each op sees the cell as the ops before it left it (`refs` for the
        // possession check)
        let current = query_cell_get(client, cell.id)
            .await
            .map_err(|e| map_cell_error(e, false))?
            .ok_or_else(cell_not_found)?;
        apply_proposal_op(client, &author, &current, op, validator)
            .await
            .map_err(|e| proposal_conflict(index, e))?;
    }
    query_cell_bump_revision(client, cell.id, Some(author.actor.id))
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)?;
    query_cell_get(client, cell.id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)
}

// -- Gates ------------------------------------------------------------------

/// A proposal a caller may see, and the gate state around it.
struct VisibleProposal {
    proposal: CellProposalRow,
    /// The proposal's live cell.
    cell: CellRow,
    /// How the caller reviews under the root ([`reviews_under_root`]).
    reviewer: Option<RootReviewer>,
}

/// Load a proposal and the gate state around it. A missing proposal, a
/// soft-deleted cell, and a caller who is neither its author nor a reviewer
/// under its root ([`reviews_under_root`], the check `cell_review` takes) are
/// the 404 mask.
async fn load_visible_proposal<C: GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    proposal_id: Uuid,
    roles: &RoleRegistry,
) -> Result<VisibleProposal, JsonrpcError> {
    let proposal = query_cell_proposal_get(client, proposal_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(proposal_not_found)?;
    let cell = query_cell_get(client, proposal.cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(proposal_not_found)?;
    let root = query_cell_get(client, proposal.root_id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let reviewer = reviews_under_root(auth, root.as_ref(), roles);
    if proposal.created_by != auth.actor.id && reviewer.is_none() {
        return Err(proposal_not_found());
    }
    Ok(VisibleProposal {
        proposal,
        cell,
        reviewer,
    })
}

// -- Handlers ---------------------------------------------------------------

async fn handle_proposal_list<C: GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    input: CellProposalListInput,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    let rows = query_cell_proposal_list(
        client,
        &CellProposalListParams {
            viewer: CellViewer::new(Some(auth)),
            moderator_roles: roles.moderator_roles(),
            cell_id: input.cell_id,
            root_id: input.root_id,
            state: input.state.unwrap_or(CellProposalState::Open),
            limit: input.limit.unwrap_or(CELL_REVIEW_LIST_LIMIT_DEFAULT),
            offset: input.offset.unwrap_or(0),
        },
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let proposals = rows
        .iter()
        .map(proposal_to_value)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "proposals": proposals }))
}

/// `cell_proposal_withdraw` — the author closes their open proposal. Anyone
/// else, a missing proposal, and one on a soft-deleted cell are the 404
/// mask; a proposal no longer open is **409** `cell_proposal_not_open`.
/// Locks the cell row, then the proposal, as staging does.
async fn handle_proposal_withdraw<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellProposalWithdrawInput,
) -> Result<Value, JsonrpcError> {
    let proposal = query_cell_proposal_get(client, input.proposal_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .filter(|p| p.created_by == auth.actor.id)
        .ok_or_else(proposal_not_found)?;
    query_cell_lock_for_write(client, proposal.cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(proposal_not_found)?;
    let locked = query_cell_proposal_lock(client, proposal.id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(proposal_not_found)?;
    if locked.state != CellProposalState::Open {
        return Err(proposal_not_open());
    }
    let withdrawn = query_cell_proposal_end(
        client,
        locked.id,
        CellProposalState::Withdrawn,
        Some(auth.actor.id),
    )
    .await
    .map_err(|e| map_cell_error(e, false))?
    .ok_or_else(proposal_not_open)?;
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellProposalWithdraw,
        json!({ "proposal_id": withdrawn.id, "cell_id": withdrawn.cell_id }),
    )
    .await?;
    Ok(json!({ "proposal": proposal_to_value(&withdrawn)? }))
}

/// `cell_proposal_review`'s method name — its spec's, and the one its refusal
/// row names.
const CELL_PROPOSAL_REVIEW_METHOD: &str = "cell_proposal_review";

/// `cell_proposal_review` — a reviewer's verdict on an open proposal.
///
/// Order: the 404 mask (not the author, not a reviewer under its root, or a
/// soft-deleted cell) → **403** `cell_review_forbidden` (its author, not a
/// reviewer) → the authority judged again under the root's scope lock and the
/// caller's account row ([`reconfirm_review_authority`]: a teardown of the
/// root or a removal of the caller in flight is **403** `role_revoked`) →
/// under the cell's row lock and then the proposal's: **409**
/// `cell_proposal_not_open` → **409** `cell_proposal_stale` (its `revision`
/// is not `expected_revision`) → for an admit, **409**
/// `cell_proposal_base_stale` (the cell's `revision` is not its
/// `base_revision`) → for an admit, **409** `cell_proposal_author_forbidden`
/// (its author no longer edits the cell). Then the decision row, and the review outcome over the
/// proposal's decisions at its current revision: `admitted` applies it
/// (**409** `cell_proposal_author_forbidden` when its author no longer edits
/// the cell; `state → applied`; a failing op is **409**
/// `cell_proposal_conflict` and nothing stays), `rejected` closes it
/// (`state → rejected`, the cell untouched), `pending` leaves it open.
/// Answers `{proposal, cell?}`, `cell` as the decision leaves it and only
/// when the reviewer reads it (view or the steward arm) — a review verb
/// returns no cell its caller can't view or steward; the audit row's
/// `revision` is the proposal revision reviewed.
async fn handle_proposal_review<C: GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellProposalReviewInput,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    let reason = review_reason(input.reason.as_deref())?;
    let VisibleProposal {
        proposal,
        cell: seen_cell,
        reviewer,
    } = load_visible_proposal(client, auth, input.proposal_id, roles).await?;
    if reviewer.is_none() {
        return Err(fuz_http::forbidden(
            "cell_proposal_review requires review authority over the governing root",
            Some(ERROR_CELL_REVIEW_FORBIDDEN),
        ));
    }
    // Judged again under the root's scope lock and the caller's account row,
    // before any row of the review: a teardown of the root or a removal of the
    // caller in flight is waited for and read ([`reconfirm_review_authority`])
    let (root, reviewer) = reconfirm_review_authority(
        client,
        ctx,
        auth,
        proposal.root_id,
        roles,
        CELL_PROPOSAL_REVIEW_METHOD,
    )
    .await?;
    // a moderator decides nothing changing their own post: neither a proposal
    // their account authored nor one on a contribution it authored. Before
    // the row locks, so the lock order and the revision binding are untouched
    if reviewer == RootReviewer::Moderator
        && (authored_by_caller_account(client, auth, Some(proposal.created_by)).await?
            || authored_by_caller_account(client, auth, seen_cell.created_by).await?)
    {
        return Err(cell_review_own_contribution());
    }
    let cell = query_cell_lock_for_write(client, proposal.cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(proposal_not_found)?;
    let proposal = query_cell_proposal_lock(client, proposal.id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(proposal_not_found)?;
    if proposal.state != CellProposalState::Open {
        return Err(proposal_not_open());
    }
    if proposal.revision != input.expected_revision.get() {
        return Err(fuz_http::conflict(
            "proposal has been amended since the revision reviewed",
            Some(ERROR_CELL_PROPOSAL_STALE),
        ));
    }
    if input.verdict == fuz_cell::CellReviewVerdict::Admit {
        if cell.revision != proposal.base_revision {
            return Err(fuz_http::conflict(
                "cell has changed since the proposal opened",
                Some(ERROR_CELL_PROPOSAL_BASE_STALE),
            ));
        }
        // an admit verdict is refused whether or not it reaches the outcome
        require_author_edits(client, &cell, &proposal).await?;
    }
    let decision = query_cell_review_decision_create(
        client,
        CellReviewDecisionCreate {
            cell_id: cell.id,
            proposal_id: Some(proposal.id),
            decided_by: auth.actor.id,
            verdict: input.verdict,
            reason: reason.as_deref(),
            decided_revision: proposal.revision,
        },
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let decisions = query_cell_review_decisions_ending_with(client, &decision)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let outcome = resolve_cell_review_outcome(
        authorizer,
        &CellReviewOutcomeInput {
            target: CellReviewTarget::Proposal,
            root_policy: root.policy,
            decisions,
        },
        &ctx.db,
    )
    .await?;
    let reviewed_revision = proposal.revision;
    let (proposal, cell) = match outcome {
        CellReviewState::Admitted => {
            // an admit that a policy reaches on a later decision applies too:
            // the base must still hold whatever verdict reached it
            if cell.revision != proposal.base_revision {
                return Err(fuz_http::conflict(
                    "cell has changed since the proposal opened",
                    Some(ERROR_CELL_PROPOSAL_BASE_STALE),
                ));
            }
            let applied = apply_proposal(client, &cell, &proposal, validator).await?;
            let closed =
                query_cell_proposal_end(client, proposal.id, CellProposalState::Applied, None)
                    .await
                    .map_err(|e| map_cell_error(e, false))?
                    .ok_or_else(proposal_not_open)?;
            (closed, applied)
        }
        CellReviewState::Rejected => {
            let closed =
                query_cell_proposal_end(client, proposal.id, CellProposalState::Rejected, None)
                    .await
                    .map_err(|e| map_cell_error(e, false))?
                    .ok_or_else(proposal_not_open)?;
            (closed, cell)
        }
        CellReviewState::Pending => (proposal, cell),
    };
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellProposalReview,
        json!({
            "proposal_id": proposal.id,
            "cell_id": proposal.cell_id,
            "root_id": proposal.root_id,
            "verdict": input.verdict.as_str(),
            "decision_id": decision.id,
            "revision": reviewed_revision,
            "state": proposal.state.as_str(),
        }),
    )
    .await?;
    let mut output = serde_json::Map::new();
    output.insert("proposal".to_owned(), proposal_to_value(&proposal)?);
    if let Some(cell) = cell_if_readable(client, auth, &cell, roles).await? {
        output.insert("cell".to_owned(), cell);
    }
    Ok(Value::Object(output))
}

/// `cell_review_list` — a cell's review decisions with their reasons,
/// newest first.
///
/// A caller who isn't a reviewer under the cell's root must read the cell
/// (view, or the steward arm), else the 404 mask, as for a soft-deleted
/// cell. Every decision for the root's reviewers and the cell's managers
/// (its owner); anyone else reads the decisions on the proposals it
/// authored. `decided_by` names the reviewer only to a reviewer under the
/// root ([`reviews_under_root`]) or a global admin; everyone else reads
/// `null` there — the verdict, reason, time and target stay.
async fn handle_review_list<C: GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    input: CellReviewListInput,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    let cell = query_cell_get(client, input.cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)?;
    let root = load_governing_root(client, &cell).await?;
    let reviewer = reviews_under_root(auth, root.as_ref(), roles).is_some();
    if !reviewer {
        let grants = load_grants_if_authed(client, Some(auth), cell.id).await?;
        admit_viewable_or_stewarded_cell(client, Some(auth), &cell, grants.as_deref(), roles)
            .await?;
    }
    let reads_all = reviewer || can_manage_cell(Some(auth), &cell);
    let author_id = (!reads_all).then_some(auth.actor.id);
    let shows_decided_by = reviewer || auth.has_scoped_role(ROLE_ADMIN, None);
    let rows = query_cell_review_decision_list(
        client,
        cell.id,
        author_id,
        input.limit.unwrap_or(CELL_REVIEW_LIST_LIMIT_DEFAULT),
        input.offset.unwrap_or(0),
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let decisions = rows
        .iter()
        .map(|row| {
            let mut value = decision_to_value(row)?;
            // reviewers are pseudonymous to everyone but their peers
            if !shows_decided_by && let Value::Object(map) = &mut value {
                map.insert("decided_by".to_owned(), Value::Null);
            }
            Ok(value)
        })
        .collect::<Result<Vec<_>, JsonrpcError>>()?;
    Ok(json!({ "decisions": decisions }))
}

// -- Spec construction ------------------------------------------------------

/// Build the proposal and review-record [`ActionSpec`]s
/// (`cell_proposal_list` / `_withdraw` / `_review`, `cell_review_list`).
///
/// Concatenated into the cell spec set by `build_cell_spec_set`, which hands
/// over its data validator, contribution authorizer and role registry — the
/// apply runs the validator, the review outcome asks the authorizer, and the
/// review authority reads the registry's moderator roles.
#[must_use]
pub fn build_cell_proposal_spec_set(
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
    roles: Arc<RoleRegistry>,
) -> Vec<ActionSpec> {
    vec![
        ActionSpec::read_only(
            "cell_proposal_list",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let roles = Arc::clone(&roles);
                let handler: ActionHandler = Arc::new(move |params, ctx| {
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        let input: CellProposalListInput = parse_strict_params(params)?;
                        validate_list_limit(
                            input.limit,
                            CELL_REVIEW_LIST_LIMIT_MAX,
                            "cell_proposal_list",
                        )?;
                        validate_list_offset(input.offset, "cell_proposal_list")?;
                        let auth = ctx.auth.actor().ok_or_else(fuz_http::unauthenticated)?;
                        fuz_db::action_db_call!(ctx, handle_proposal_list(auth, input, &roles))
                    })
                });
                handler
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        // the filters narrow a set already limited to the caller's own and
        // the roots it reviews
        .with_id_access(&[("cell_id", IdAccess::View), ("root_id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            "cell_proposal_withdraw",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let handler: ActionHandler = Arc::new(|params, ctx| {
                    Box::pin(async move {
                        let input: CellProposalWithdrawInput = parse_strict_params(params)?;
                        let auth = ctx.auth.actor().ok_or_else(fuz_http::unauthenticated)?;
                        fuz_db::action_db_call!(ctx, handle_proposal_withdraw(&ctx, auth, input))
                    })
                });
                handler
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("proposal_id", IdAccess::Own(IdAccessGrain::Actor))]),
        ActionSpec::with_side_effects(
            CELL_PROPOSAL_REVIEW_METHOD,
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let validator = validator.cloned();
                let authorizer = authorizer.cloned();
                let roles = Arc::clone(&roles);
                let handler: ActionHandler = Arc::new(move |params, ctx| {
                    let validator = validator.clone();
                    let authorizer = authorizer.clone();
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        let input: CellProposalReviewInput = parse_strict_params(params)?;
                        let auth = ctx.auth.actor().ok_or_else(fuz_http::unauthenticated)?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_proposal_review(
                                &ctx,
                                auth,
                                input,
                                validator.as_ref(),
                                authorizer.as_ref(),
                                &roles
                            )
                        )
                    })
                });
                handler
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        // `view` (its author or a reviewer); review authority over the root
        // derived from it, as `cell_review`'s
        .with_id_access(&[("proposal_id", IdAccess::View)]),
        ActionSpec::read_only(
            "cell_review_list",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let handler: ActionHandler = Arc::new(move |params, ctx| {
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        let input: CellReviewListInput = parse_strict_params(params)?;
                        validate_list_limit(
                            input.limit,
                            CELL_REVIEW_LIST_LIMIT_MAX,
                            "cell_review_list",
                        )?;
                        validate_list_offset(input.offset, "cell_review_list")?;
                        let auth = ctx.auth.actor().ok_or_else(fuz_http::unauthenticated)?;
                        fuz_db::action_db_call!(ctx, handle_review_list(auth, input, &roles))
                    })
                });
                handler
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        .with_id_access(&[("cell_id", IdAccess::View)]),
    ]
}
