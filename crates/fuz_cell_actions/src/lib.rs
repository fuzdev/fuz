//! `fuz_cell_actions` — the cell RPC action-spec set atop `fuz_cell` storage.
//!
//! The upper half of the cell layer: the self-contained
//! [`build_cell_spec_set`] of [`fuz_actions::ActionSpec`]s and their
//! handlers. `fuz_cell` owns the storage/authz/DDL half (queries, schema,
//! the cell rule in SQL and the read a gate takes when it needs the row,
//! migrations); this crate composes those into the RPC verbs consumers mount.
//!
//! The split mirrors the fact layer's `fuz_fact` (storage) / `fuz_fact_serving`
//! (serving) cut: a consumer that wants cell *storage* without the RPC verbs
//! (e.g. a serving facade gating on the one read) depends on `fuz_cell`
//! alone; a consumer mounting the verb surface adds `fuz_cell_actions`.
//!
//! Consumers mount the layer exactly as they mount `fuz_auth`:
//!
//! ```ignore
//! use std::sync::Arc;
//! use fuz_db::run_migrations;
//!
//! // FK order: auth (creates `actor`) precedes cell and fact. The fact chain
//! // carries `fact_holder`, which ref admission reads; without it every new
//! // fact ref a non-admin writes is refused.
//! run_migrations(
//!     &pool,
//!     &[fuz_auth::AUTH_MIGRATIONS, fuz_cell::CELL_MIGRATIONS, fuz_fact::FACT_MIGRATIONS],
//! )
//! .await?;
//!
//! // One role registry — the auth surface's, which role-shaped
//! // `cell_grant`s validate against too.
//! let roles = Arc::new(fuz_auth::RoleRegistry::default());
//! let mut specs = fuz_actions::PROTOCOL_ACTION_SPECS();
//! specs.extend(fuz_actions::auth_adapter::build_auth_spec_set(
//!     /* audit, closer, authorize, */ Arc::clone(&roles), /* login_account_rate_limiter */
//! ));
//! // No validator + no authorizers = open create and open grant; the
//! // create authorizer is named even when it is `None`.
//! specs.extend(fuz_cell_actions::build_cell_spec_set(
//!     fuz_cell_actions::CellSpecSetOptions::new(roles, None),
//! ));
//! let registry = fuz_actions::ActionRegistry::compile(specs)?;
//! ```
//!
//! ## Current scope
//!
//! The verbs span these families: the core verbs (`cell_create` / `cell_get` /
//! `cell_update` / `cell_delete` / `cell_list` / `cell_clone`), the
//! `cell_grant_*` ACL verbs (`create` / `revoke` / `list`), the
//! `cell_field_*` named-relation verbs (`set` / `remove` / `list`), the
//! `cell_member_*` list-member verbs (`insert` / `move` / `remove` / `list`),
//! and `cell_audit_list` (the per-cell timeline).
//!
//! Authz consults the `cell_grant` branch (actor- and role-shaped admits),
//! and `cell_list` honors it too — grant-admitted cells appear, and
//! `shared_with: 'me'` returns the caller's grant footprint. `cell_list`
//! answers a keyset page (`fuz_db::list_page`) whose cursor names its order,
//! except for an `ids` batch, which is never paged. Every verb answering a
//! cell projects it for the caller's level: `updated_by` is `null` below
//! edit and `grant_count` below manage. `cell_get`
//! bundles the forward fields + members whose far end the caller may view,
//! filtered in SQL before [`CELL_RELATIONS_BUNDLE_LIMIT`], so `*_truncated`
//! means more edges the caller may view. Relation
//! reads (`cell_field_list` / `cell_member_list`) are bidirectional: the
//! cell named is view-gated, and a page holds the edges whose other end the
//! caller may view, filtered in SQL before the limit.
//!
//! `cell_clone` copies the source as an unparented cell, with its viewable
//! members at their positions (deep, each member cell is cloned too, depth 1)
//! and its outgoing fields to viewable targets, nulls `path`, and stamps the
//! caller as owner with zero grants. It refuses `400 cell_clone_too_large` past
//! [`CELL_RELATIONS_BUNDLE_LIMIT`] viewable fields or members, or
//! [`CELL_CLONE_DATA_BYTES_MAX`] of `data`.
//!
//! `cell_create`, `cell_update`, and `cell_clone` gate the fact refs their
//! `data` introduces on **possession**: a non-admin write may add a ref only
//! to a fact its acting actor holds, else `403 cell_ref_not_held` — answered
//! from `fact_holder` rows alone, so it says nothing about whether a fact
//! exists. Refs a cell (or a clone's source row) already carries stay
//! admitted. The gate and its rationale:
//! [`ERROR_CELL_REF_NOT_HELD`] and the `cell_ref_admission` module.
//!
//! Every write verb emits its audit event in-tx with the mutation
//! (routing via [`fuz_auth::AUDIT_EVENT_SPECS`]); `cell_audit_list` reads
//! that per-cell timeline, for a global admin alone.

pub mod cell_action_specs;
pub mod cell_audit_action_specs;
pub mod cell_field_action_specs;
pub mod cell_grant_action_specs;
pub mod cell_member_action_specs;
mod cell_ref_admission;

pub use cell_action_specs::{
    CELL_CLONE_DATA_BYTES_MAX, CELL_RELATIONS_BUNDLE_LIMIT, CellCreateAuthorize,
    CellCreateAuthorizeInput, CellCreateVerdict, CellDataValidator, CellSpecSetOptions,
    ERROR_CELL_CLONE_TOO_LARGE, ERROR_CELL_CREATE_FORBIDDEN, ERROR_CELL_GET_REQUIRES_ID_OR_PATH,
    ERROR_CELL_KIND_EMPTY, ERROR_CELL_KIND_IN_DATA, ERROR_CELL_LIST_CREATED_BY_REQUIRES_AUTH,
    ERROR_CELL_LIST_IDS_UNPAGED, ERROR_CELL_LIST_SHARED_WITH_REQUIRES_AUTH, ERROR_CELL_NOT_FOUND,
    ERROR_CELL_PATH_ADMIN_ONLY, ERROR_CELL_PATH_TAKEN, ERROR_CELL_REF_NOT_HELD,
    ERROR_CELL_RELATION_LIST_WITH_CELLS_LIMIT, ERROR_CELL_VISIBILITY_MANAGE_ONLY,
    build_cell_spec_set, cell_to_value,
};
pub use cell_audit_action_specs::build_cell_audit_spec_set;
pub use cell_field_action_specs::{
    ERROR_CELL_FIELD_LIST_REQUIRES_SOURCE_OR_TARGET, build_cell_field_spec_set,
};
pub use cell_grant_action_specs::{
    CellGrantCreateAuthorize, CellGrantCreateAuthorizeInput, CellGrantRevokeAuthorize,
    CellGrantRevokeAuthorizeInput, ERROR_CELL_GRANT_NOT_AUTHORIZED, ERROR_CELL_GRANT_NOT_FOUND,
    ERROR_CELL_GRANT_PRINCIPAL_IS_OWNER, ERROR_CELL_GRANT_UNKNOWN_ROLE, build_cell_grant_spec_set,
};
pub use cell_member_action_specs::{
    ERROR_CELL_MEMBER_LIST_REQUIRES_LIST_OR_MEMBER, ERROR_CELL_MEMBER_POSITION_TAKEN,
    build_cell_member_spec_set,
};
