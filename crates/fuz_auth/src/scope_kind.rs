//! The scope-kind registry and the scope rules of the grant verbs.
//!
//! The registry holds the kinds a scoped role grant may name, each with the
//! resolver that says whether a scope of it exists. Every grant verb holds a
//! scoped grant or offer to two rules, beside whatever the mounting's
//! [`OfferCreateAuthorize`](crate::OfferCreateAuthorize) decides, so no custom
//! policy can skip them:
//!
//! - **the kind applies** ([`RoleRegistry::scope_kind_applies`]): a registered
//!   kind the role lists in [`RoleSpec::applicable_scope_kinds`] — and, for a
//!   role with a [`RoleSpec::scope_authority`], never the global scope. Read
//!   from the registry alone, so `role_grant_offer_create` and
//!   `role_grant_assign` refuse it before any read
//!   (`role_grant_scope_kind_not_applicable`).
//! - **the scope exists** ([`RoleRegistry::scope_exists`]): the kind's
//!   [`ScopeExists`], run after the caller's `authorize` admits the grant,
//!   under the scope lock shared, so a caller refused the grant never learns
//!   whether the scope exists (`role_grant_scope_not_found`). A pending offer
//!   is held to both again at accept and at its grantor's next revoke
//!   ([`OfferGrantorCheck`](crate::OfferGrantorCheck)).
//!
//! Twin of TS `auth/scope_kind_schema.ts` (`create_scope_kind_registry`,
//! `ScopeKindMeta.exists`) and `auth/grant_scope.ts`.
//!
//! [`RoleSpec::applicable_scope_kinds`]: crate::RoleSpec::applicable_scope_kinds
//! [`RoleSpec::scope_authority`]: crate::RoleSpec::scope_authority

use std::collections::HashMap;
use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_db::ActionDb;
use fuz_http::JsonrpcError;
use uuid::Uuid;

use crate::name_schema::{NAME_LENGTH_MAX, is_valid_name};
use crate::role::RoleRegistry;

/// Whether a scope of a kind exists — a live row of whatever the kind names (a
/// classroom, a space cell).
///
/// The grant verbs call it for a scoped `role_grant_offer_create` and
/// `role_grant_assign` (after the caller's `authorize` admits it, under the
/// scope lock shared), and the offer re-check calls it for a pending scoped
/// offer at accept and at its grantor's next revoke
/// ([`OfferGrantorCheck::scope_exists`](crate::OfferGrantorCheck::scope_exists)).
///
/// `db` is the request's own handle — the request transaction — so the read
/// sees the request's snapshot; read through it with
/// [`fuz_db::action_db_dispatch!`]. **Read-only**, as
/// [`OfferCreateAuthorize`](crate::OfferCreateAuthorize) is. Under the scope
/// lock (create, assign, accept) a teardown that committed first is seen and
/// one still to come waits — given a teardown that ends the scope's grants
/// ([`crate::query_role_grant_revoke_for_scope`]) or takes
/// [`crate::query_scope_lock_exclusive`] before it removes the scope's row, as
/// `cell_delete` does for a cell-backed kind (`fuz_cell::CellScopeExists`),
/// whose delete is that teardown. An `Err` aborts the request: the verb
/// answers it, and a revoke whose re-check errs revokes nothing.
///
/// **Object-safe** — held as `Arc<dyn ScopeExists>`; async via [`BoxFuture`]
/// per the spine's dyn-trait carve-out. Twin of TS `ScopeExists`.
pub trait ScopeExists: Send + Sync {
    /// Whether `scope_id` names a live scope of this kind.
    fn exists<'a>(
        &'a self,
        scope_id: Uuid,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>>;

    /// The `cell.kind` whose cells are this kind's scopes, when its scopes are
    /// cells (`fuz_cell::CellScopeExists`). Defaults to `None`; a resolver that
    /// wraps or delegates to `CellScopeExists` must forward it, or its scopes
    /// get no teardown.
    ///
    /// `cell_delete` reads it ([`RoleRegistry::cell_kind_is_scope`]): deleting
    /// a cell of a kind some registered scope kind names tears the scope down
    /// in the delete's transaction. Twin of TS `ScopeKindMeta.cell_kind`.
    fn cell_kind(&self) -> Option<&str> {
        None
    }
}

/// One scope kind: its name and its [`ScopeExists`]. The resolver is required:
/// a kind the spine can't check would let a grant land at a scope that was
/// never made. Twin of a TS `ScopeKindMeta` entry.
#[derive(Clone)]
pub struct ScopeKindSpec {
    /// The kind's name — the `scope_kind` a grant carries. Must satisfy
    /// [`is_valid_name`].
    pub name: String,
    /// Whether a scope of the kind exists.
    pub exists: Arc<dyn ScopeExists>,
}

impl ScopeKindSpec {
    /// A scope kind named `name`, resolved by `exists`.
    #[must_use]
    pub fn new(name: impl Into<String>, exists: impl ScopeExists + 'static) -> Self {
        Self {
            name: name.into(),
            exists: Arc::new(exists),
        }
    }

    /// The `cell.kind` whose cells are the kind's scopes — its resolver's
    /// [`ScopeExists::cell_kind`].
    #[must_use]
    pub fn cell_kind(&self) -> Option<&str> {
        self.exists.cell_kind()
    }
}

impl std::fmt::Debug for ScopeKindSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeKindSpec")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Construction error for a [`ScopeKindRegistry`] — a startup
/// misconfiguration. Mirrors TS `create_scope_kind_registry`'s throws.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ScopeKindRegistryError {
    /// A kind name violated [`is_valid_name`] (so no registry declares the
    /// index-side `'GLOBAL'` token).
    #[error(
        "invalid scope-kind name \"{0}\": must be lowercase letters and underscores \
         (a-z_), no leading, trailing or consecutive underscores, at most {max} characters",
        max = NAME_LENGTH_MAX
    )]
    InvalidName(String),
    /// Two kinds share a name.
    #[error("duplicate scope-kind name \"{0}\"")]
    Duplicate(String),
}

/// The consumer's scope kinds — open, no builtins.
///
/// Pass it to [`RoleRegistry::with_scope_kinds`], which checks every
/// [`RoleSpec::applicable_scope_kinds`](crate::RoleSpec::applicable_scope_kinds)
/// entry against it and carries it to the grant verbs. The default holds no
/// kind: every role is global-only. Twin of TS `ScopeKindRegistry`.
#[derive(Clone, Default)]
pub struct ScopeKindRegistry {
    kinds: HashMap<String, Arc<dyn ScopeExists>>,
}

impl std::fmt::Debug for ScopeKindRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeKindRegistry")
            .field("kinds", &self.kind_names())
            .finish()
    }
}

impl ScopeKindRegistry {
    /// Build the registry from the consumer's kinds.
    ///
    /// # Errors
    ///
    /// [`ScopeKindRegistryError`] on an invalid or duplicate name.
    pub fn new(kinds: Vec<ScopeKindSpec>) -> Result<Self, ScopeKindRegistryError> {
        let mut registry = Self::default();
        for spec in kinds {
            if !is_valid_name(&spec.name) {
                return Err(ScopeKindRegistryError::InvalidName(spec.name));
            }
            if registry.kinds.contains_key(&spec.name) {
                return Err(ScopeKindRegistryError::Duplicate(spec.name));
            }
            registry.kinds.insert(spec.name, spec.exists);
        }
        Ok(registry)
    }

    /// Whether `kind` is registered.
    #[must_use]
    pub fn contains(&self, kind: &str) -> bool {
        self.kinds.contains_key(kind)
    }

    /// Every registered kind, sorted.
    #[must_use]
    pub fn kind_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self.kinds.keys().cloned().collect();
        out.sort();
        out
    }

    fn resolver(&self, kind: &str) -> Option<&Arc<dyn ScopeExists>> {
        self.kinds.get(kind)
    }

    /// The `cell.kind` whose cells are `kind`'s scopes
    /// ([`ScopeExists::cell_kind`]); `None` for an unregistered kind or one
    /// whose scopes aren't cells.
    pub(crate) fn cell_kind_of(&self, kind: &str) -> Option<&str> {
        self.kinds.get(kind).and_then(|exists| exists.cell_kind())
    }

    /// Whether a registered kind's scopes are cells of `cell_kind`
    /// ([`ScopeExists::cell_kind`]).
    fn has_cell_kind(&self, cell_kind: &str) -> bool {
        self.kinds
            .values()
            .any(|exists| exists.cell_kind() == Some(cell_kind))
    }
}

impl RoleRegistry {
    /// Whether `role` may be granted at `scope_kind`: a global grant (`None`)
    /// may unless the role declares a
    /// [`RoleSpec::scope_authority`](crate::RoleSpec::scope_authority) (an
    /// authority over a scope means nothing held globally); a scoped one only
    /// at a registered kind the role lists in its
    /// [`RoleSpec::applicable_scope_kinds`](crate::RoleSpec::applicable_scope_kinds).
    /// A builtin role lists none, so it is global-only here too. Twin of TS
    /// `grant_scope_kind_applies`.
    #[must_use]
    pub fn scope_kind_applies(&self, role: &str, scope_kind: Option<&str>) -> bool {
        let spec = self.spec(role);
        let Some(kind) = scope_kind else {
            return spec.is_none_or(|spec| spec.scope_authority.is_none());
        };
        self.scope_kinds().contains(kind)
            && spec.is_some_and(|spec| spec.applicable_scope_kinds.iter().any(|k| k == kind))
    }

    /// Whether a grant's scope exists — its kind's [`ScopeExists`]; a global
    /// grant (`scope_id` `None`) has no scope to check. An unregistered kind
    /// answers `false` (fail closed; the verbs refuse one earlier, by
    /// [`Self::scope_kind_applies`]). Twin of TS `grant_scope_exists`.
    ///
    /// # Errors
    ///
    /// The resolver's error.
    pub async fn scope_exists(
        &self,
        scope_kind: Option<&str>,
        scope_id: Option<Uuid>,
        db: &ActionDb<'_>,
    ) -> Result<bool, JsonrpcError> {
        let (Some(kind), Some(scope_id)) = (scope_kind, scope_id) else {
            return Ok(true);
        };
        let Some(resolver) = self.scope_kinds().resolver(kind) else {
            return Ok(false);
        };
        resolver.exists(scope_id, db).await
    }

    /// Whether a cell of `cell_kind` is a scope: some registered kind's scopes
    /// are cells of it ([`ScopeExists::cell_kind`]). `cell_delete` tears such
    /// a cell's scope down in its transaction — every active grant at the cell
    /// revoked and every pending offer superseded, reason `scope_destroyed`
    /// ([`crate::query_role_grant_revoke_for_scope`]). Twin of TS
    /// `cell_kind_is_scope`.
    #[must_use]
    pub fn cell_kind_is_scope(&self, cell_kind: &str) -> bool {
        self.scope_kinds().has_cell_kind(cell_kind)
    }
}
