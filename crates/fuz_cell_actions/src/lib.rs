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
//! A server mounts the layer through `fuz_actions::server`, as it does
//! `fuz_auth`:
//!
//! ```ignore
//! use std::sync::Arc;
//! use fuz_actions::server::assemble_action_registry;
//!
//! // The boot (`create_app_backend`) runs the migrations the server lists on
//! // `AppBackendSpec::migration_namespaces`, in FK order: auth (creates
//! // `actor`) first, then `fuz_cell::CELL_MIGRATIONS` and
//! // `fuz_fact::FACT_MIGRATIONS`. The fact chain carries `fact_holder`, which
//! // ref admission reads; without it every new fact ref a non-admin writes is
//! // refused.
//!
//! // One role registry — the auth surface's, which role-shaped
//! // `cell_grant`s validate against too.
//! let roles = Arc::new(fuz_auth::RoleRegistry::default());
//! let mut specs = fuz_actions::protocol_action_specs();
//! // `backend` is the server's `fuz_actions::server::AppBackend`.
//! specs.extend(backend.auth_spec_set(authorize, Arc::clone(&roles)));
//! // No validator + no authorizers = open create and open grant; the
//! // create authorizer is named even when it is `None`.
//! specs.extend(fuz_cell_actions::build_cell_spec_set(
//!     fuz_cell_actions::CellSpecSetOptions::new(roles, None),
//! ));
//! // `app` is the server's own state. The two factories are its test binary's;
//! // production passes `None` for both.
//! let registry = assemble_action_registry(
//!     specs,
//!     &backend,
//!     || Arc::clone(&app),
//!     extra_action_specs_factory,
//!     final_action_specs_factory,
//! )?;
//! ```
//!
//! ## Current scope
//!
//! The verbs span these families: the core verbs (`cell_create` / `cell_get` /
//! `cell_update` / `cell_delete` / `cell_find` / `cell_clone`), the
//! `cell_grant_*` ACL verbs (`create` / `revoke` / `find`), the
//! `cell_field_*` named-relation verbs (`set` / `remove` / `find`), the
//! `cell_item_*` list-item verbs (`insert` / `move` / `remove` / `find`),
//! and `cell_audit_find` (the per-cell timeline).
//!
//! Authz consults the `cell_grant` branch (actor- and role-shaped admits),
//! and `cell_find` honors it too — grant-admitted cells appear, and
//! `shared_with: 'me'` returns the caller's grant footprint. `cell_find`
//! answers a keyset page (`fuz_db::find_page`) whose cursor names its order,
//! except for an `ids` batch, which is never paged. A page of cells holds at
//! most [`CELL_FIND_DATA_BYTES_MAX`] of `data`, or one larger cell, so it can
//! end before `limit`, and only a null `next_cursor` ends the find; an `ids`
//! batch past it is refused ([`ERROR_CELL_FIND_IDS_TOO_LARGE`]). Every verb answering a
//! cell projects it for the caller's level: `updated_by` is `null` below
//! edit and `grant_count` below manage. `cell_get`
//! bundles the forward fields + items whose far end the caller may view,
//! filtered in SQL before [`CELL_RELATIONS_BUNDLE_LIMIT`], so `*_truncated`
//! means more edges the caller may view. Relation
//! reads (`cell_field_find` / `cell_item_find`) are bidirectional: the
//! cell named is view-gated, and a page holds the edges whose other end the
//! caller may view, filtered in SQL before the limit. `with_cells` ends the
//! page of edges where their cells reach the same bound.
//!
//! `cell_clone` copies the source as an unparented cell, with its viewable
//! items at their positions (deep, each item cell is cloned too, depth 1)
//! and its outgoing fields to viewable targets, nulls `path`, and stamps the
//! caller as owner with zero grants. Every cell it writes is private, whatever
//! its source's `visibility`. It refuses `400 cell_clone_too_large` past
//! [`CELL_RELATIONS_BUNDLE_LIMIT`] viewable fields or items, or
//! [`CELL_CLONE_DATA_BYTES_MAX`] of `data`, or when a cell it would write holds
//! more JSON tokens than one request may ([`fuz_http::MAX_JSON_TOKENS`]).
//!
//! `cell_create` and `cell_clone` take a `nonce`, which makes them safe to
//! resend: the cell's id is derived from it ([`fuz_cell::cell_derived_id`]) and
//! looked for before every other check of the handler. A repeat makes and audits
//! nothing, and answers the cell the first one made with `created: false`, read
//! at the caller's level now, or refuses with [`ERROR_CELL_NONCE_SPENT`] when the
//! caller can't view it.
//!
//! `cell_update` and the field and item writes take an `expected_revision`, and
//! refuse with [`ERROR_CELL_REVISION_CONFLICT`] when the cell they write is at
//! another. The check runs on the locked row, after the edit gate and before
//! anything else the write decides on that row.
//!
//! `cell_create`, `cell_update`, and `cell_clone` gate the fact refs their
//! `data` introduces on **possession**: a non-admin write may add a ref only
//! to a fact its acting actor holds, else `403 cell_ref_not_held` — answered
//! from `fact_holder` rows alone, so it says nothing about whether a fact
//! exists. Refs a cell (or a clone's source row) already carries stay
//! admitted. The gate and its rationale:
//! [`ERROR_CELL_REF_NOT_HELD`] and the `cell_ref_admission` module.
//!
//! Every write verb emits its audit event in-tx with the mutation, as every
//! success row is written ([`fuz_auth::route_audit_emit`]); `cell_audit_find`
//! reads that per-cell timeline, for a global admin alone.

pub mod cell_action_specs;
pub mod cell_audit_action_specs;
pub mod cell_field_action_specs;
pub mod cell_grant_action_specs;
pub mod cell_item_action_specs;
mod cell_ref_admission;

pub use cell_action_specs::{
    CELL_CLONE_DATA_BYTES_MAX, CELL_FIND_DATA_BYTES_MAX, CELL_RELATIONS_BUNDLE_LIMIT,
    CellCreateAuthorize, CellCreateAuthorizeInput, CellCreateVerdict, CellDataValidator,
    CellSpecSetOptions, ERROR_CELL_CLONE_TOO_LARGE, ERROR_CELL_CREATE_FORBIDDEN,
    ERROR_CELL_FIND_CREATED_BY_REQUIRES_AUTH, ERROR_CELL_FIND_IDS_TOO_LARGE,
    ERROR_CELL_FIND_IDS_UNPAGED, ERROR_CELL_FIND_SHARED_WITH_REQUIRES_AUTH,
    ERROR_CELL_GET_REQUIRES_ID_OR_PATH, ERROR_CELL_KIND_EMPTY, ERROR_CELL_KIND_IN_DATA,
    ERROR_CELL_NONCE_SPENT, ERROR_CELL_NOT_FOUND, ERROR_CELL_PATH_ADMIN_ONLY,
    ERROR_CELL_PATH_TAKEN, ERROR_CELL_REF_NOT_HELD, ERROR_CELL_RELATION_FIND_WITH_CELLS_LIMIT,
    ERROR_CELL_REVISION_CONFLICT, ERROR_CELL_VISIBILITY_MANAGE_ONLY, build_cell_spec_set,
};
pub use cell_audit_action_specs::build_cell_audit_spec_set;
pub use cell_field_action_specs::{
    ERROR_CELL_FIELD_FIND_REQUIRES_SOURCE_OR_TARGET, build_cell_field_spec_set,
};
pub use cell_grant_action_specs::{
    CellGrantCreateAuthorize, CellGrantCreateAuthorizeInput, CellGrantRevokeAuthorize,
    CellGrantRevokeAuthorizeInput, ERROR_CELL_GRANT_NOT_AUTHORIZED, ERROR_CELL_GRANT_NOT_FOUND,
    ERROR_CELL_GRANT_PRINCIPAL_IS_OWNER, ERROR_CELL_GRANT_UNKNOWN_ROLE, build_cell_grant_spec_set,
};
pub use cell_item_action_specs::{
    ERROR_CELL_ITEM_FIND_REQUIRES_LIST_OR_ITEM, ERROR_CELL_ITEM_POSITION_TAKEN,
    build_cell_item_spec_set,
};
