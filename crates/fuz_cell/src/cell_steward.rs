//! The steward read arm, with the governing-root load it needs.
//!
//! [`crate::can_steward_cell`] is pure over `(auth, cell, root, roles)`;
//! [`cell_steward_admits`] is the composition every steward site runs after
//! [`crate::can_view_cell`] denies: it loads the governing root (active rows
//! only, so a soft-deleted root stewards nothing) and applies the predicate.
//! It short-circuits with no query unless the caller is authenticated and the
//! cell is a pending or rejected contribution.
//!
//! **Where the steward arm applies** — the read surfaces a reviewer works
//! from: `cell_get`, the cell-scoped fact route, and `cell_list`'s general
//! predicate (the SQL twin in [`crate::cell_queries::query_cell_list`]). The
//! review verbs (`cell_review`, the proposal verbs) don't need it: their own
//! root-authority check reaches any contribution under a root the caller
//! reviews, an admitted one its author narrowed to private included; for
//! anyone else `cell_review` falls back to the view-or-steward mask.
//!
//! **Who reviews** is [`crate::root_reviewer`]: a manager of the governing
//! root (a global admin or its owner), or a moderator of it (an active grant
//! of a [`ScopeAuthority::Moderator`](fuz_auth::ScopeAuthority::Moderator)
//! role scoped to the root). A moderator reviews and reads as a steward but
//! holds no manage power, and is refused (`cell_review_own_contribution`) a
//! decision on anything its own account authored: a contribution, a proposal,
//! or another author's proposal on its contribution.
//!
//! **Where it must not** — every other read keeps [`crate::can_view_cell`]
//! alone: `cell_clone` (a steward copying a contribution out from under its
//! review), the parent check on `cell_create` (a steward contributing
//! under a pending post), the relation endpoint gates,
//! [`crate::filter_visible_targets`] (the `cell_get` bundle), the field / item
//! lists' SQL view filter ([`crate::cell_access_sql`]) and `cell_item_move`'s
//! slot filter, `cell_list`'s `shared_with` semi-join (a grant footprint, not
//! a review queue), and `cell_grant_revoke`'s `still_admitted` recompute.
//! Widening one of these is a decision, not a sweep. Twin of `fuz_app`'s `auth/cell_steward.ts`.

use deadpool_postgres::GenericClient;
use fuz_auth::{RequestActorContext, RoleRegistry};

use crate::cell_authz::can_steward_cell;
use crate::cell_queries::query_cell_get;
use crate::cell_review::cell_review_is_stewardable;
use crate::cell_schema::CellRow;
use crate::error::CellError;

/// Whether `auth` stewards `cell` — loads the governing root and applies
/// [`can_steward_cell`].
///
/// Returns `false` without a query for an unauthenticated caller, a root, or
/// a cell whose review isn't `pending` / `rejected`; a missing or
/// soft-deleted root is `false` too. `roles` names the moderator roles
/// ([`RoleRegistry::moderator_roles`]).
///
/// # Errors
///
/// [`CellError`] on driver / decode failure of the root load.
pub async fn cell_steward_admits<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    cell: &CellRow,
    roles: &RoleRegistry,
) -> Result<bool, CellError> {
    let Some(root_id) = cell.root_id else {
        return Ok(false);
    };
    if auth.is_none() || !cell_review_is_stewardable(cell.review_state.as_deref()) {
        return Ok(false);
    }
    let Some(root) = query_cell_get(client, root_id).await? else {
        return Ok(false);
    };
    Ok(can_steward_cell(auth, cell, &root, roles))
}
