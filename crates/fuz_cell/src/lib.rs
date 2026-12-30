//! `fuz_cell` — the cell content primitive for the fuz spine.
//!
//! A single `cell` table whose JSONB `data` is interpreted by view
//! shape, with `visibility` (`private` or `public`, a checked text column)
//! and the normalized `cell_grant` / `cell_field` / `cell_item` sibling
//! tables. `path` is the sole namespace axis — globally unique on active
//! rows. Soft delete via `deleted_at`. Mirrors
//! `fuz_app`'s TS cell layer; the wire contract is
//! `fuz_app/auth/cell_action_specs.ts`.
//!
//! ## Layering
//!
//! `fuz_cell` is the **storage/authz/DDL** half of the cell layer: the
//! `CELL_MIGRATIONS` namespace, the `cell_*` query modules, the cell rule in
//! SQL ([`cell_access_sql`]) and the read a gate takes when it needs the row
//! ([`cell_queries::query_cell_for_caller`]), and the row/input schema
//! types. It depends
//! on `fuz_db` / `fuz_auth` / `fuz_http` (the wire-UUID serde adapters) /
//! `fuz_sys` / serde — **no `fuz_actions`** (audited by `fuz_audit`) — so a
//! consumer that wants cell storage + authz without the RPC verbs (e.g. a
//! serving facade reading a cell with the caller's level on it) can depend
//! on it alone.
//!
//! The RPC verb surface — `build_cell_spec_set` and the
//! cell/grant/field/item/audit `ActionSpec` handlers — lives in the sibling
//! `fuz_cell_actions` crate. The cut mirrors the fact layer's `fuz_fact`
//! (storage) / `fuz_fact_serving` (serving) split.
//!
//! ```ignore
//! use fuz_db::run_migrations;
//!
//! // FK order: auth (creates `actor`) → cell.
//! run_migrations(&pool, &[fuz_auth::AUTH_MIGRATIONS, fuz_cell::CELL_MIGRATIONS]).await?;
//! ```
//!
//! ## Current scope
//!
//! Storage + authz for the cell primitive: a single `cell` table (+ the
//! `cell_grant` / `cell_field` / `cell_item` siblings), CRUD + relation +
//! audit queries, the caller's [`CellAccess`] level (view: admin ‖ owner ‖
//! public ‖ grant-admit [scope-matched]; edit: admin ‖ owner ‖ an `editor`
//! grant on an owned cell; manage: admin ‖ owner), the rule's SQL forms
//! ([`cell_access_sql`]: the view predicate the relation finds, `cell_find`,
//! and `cell_clone` apply before their limit, and the level), the read a cell
//! gate takes when it needs the row ([`cell_queries::query_cell_for_caller`]). The
//! relation finds, the `cell_get` bundle included, keep only edges whose far
//! end the caller may view, before their limit. The RPC verbs
//! that build on these live in `fuz_cell_actions`.

pub mod cell_access_sql;
pub mod cell_audit_queries;
pub mod cell_audit_schema;
pub mod cell_derived_id;
pub mod cell_field_queries;
pub mod cell_field_schema;
pub mod cell_grant_queries;
pub mod cell_grant_schema;
pub mod cell_item_queries;
pub mod cell_item_schema;
pub mod cell_queries;
pub mod cell_schema;
pub mod cell_scope;
pub mod error;
pub mod json_text;
pub mod migrations;

pub use cell_access_sql::{CellAccess, CellCaller};
pub use cell_audit_schema::{
    CELL_AUDIT_FIND_LIMIT_DEFAULT, CELL_AUDIT_FIND_LIMIT_MAX, CellAuditEventRow,
};
pub use cell_derived_id::{derive_cell_clone_id, derive_cell_create_id};
pub use cell_field_schema::CellFieldRow;
pub use cell_grant_schema::{CellGrantLevel, CellGrantRow};
pub use cell_item_schema::CellItemRow;
pub use cell_schema::{
    CellData, CellDataError, CellJson, CellNonce, CellRow, CellVisibility, to_cell_json,
};
pub use cell_scope::CellScopeExists;
pub use error::CellError;
pub use json_text::JsonText;
pub use migrations::{
    CELL_COLUMN_PROJECTIONS, CELL_DROP_TABLES, CELL_MIGRATIONS, CELL_MIGRATIONS_NAMESPACE,
};
