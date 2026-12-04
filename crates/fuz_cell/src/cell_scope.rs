//! A scope kind whose scopes are cells — a forum's spaces, a cord's cords.
//!
//! [`CellScopeExists`] is the [`ScopeExists`] such a kind registers
//! ([`fuz_auth::ScopeKindSpec`]): a scope exists while its cell is live (not
//! soft-deleted) and of the kind's `cell.kind`, so another kind's cell id is no
//! scope of it. Twin of TS `create_cell_scope_exists`.
//!
//! The `cell_delete` action takes the cell's scope lock exclusive
//! ([`fuz_auth::query_scope_lock_exclusive`]) before its row
//! ([`query_cell_delete`](crate::cell_queries::query_cell_delete) alone takes
//! none), so a grant, an assign or an accept racing it either commits first
//! or reads the cell deleted. The delete revokes nothing: what landed before
//! it stays at the dead scope until a teardown ends it
//! ([`fuz_auth::query_role_grant_revoke_for_scope`]).

use std::future::Future;
use std::pin::Pin;

use fuz_auth::ScopeExists;
use fuz_db::{ActionDb, action_db_dispatch};
use fuz_http::{JsonrpcError, internal_error_with_source};
use uuid::Uuid;

use crate::cell_queries::query_cell_live_of_kind;

/// The resolver of a scope kind whose scopes are cells of one `cell.kind`.
#[derive(Debug, Clone)]
pub struct CellScopeExists {
    /// The `cell.kind` every scope of the scope kind has.
    pub cell_kind: String,
}

impl CellScopeExists {
    /// Scopes are live cells of `cell_kind`.
    #[must_use]
    pub fn new(cell_kind: impl Into<String>) -> Self {
        Self {
            cell_kind: cell_kind.into(),
        }
    }
}

impl ScopeExists for CellScopeExists {
    fn exists<'a>(
        &'a self,
        scope_id: Uuid,
        db: &'a ActionDb<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<bool, JsonrpcError>> + Send + 'a>> {
        Box::pin(async move {
            action_db_dispatch!(db, client => {
                query_cell_live_of_kind(client, scope_id, &self.cell_kind).await
            })
            .map_err(|e| internal_error_with_source("cell scope existence read failed", &e))
        })
    }
}
