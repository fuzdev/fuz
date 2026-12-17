//! [`crate::cell_authz::can_view_cell`] in SQL — the view predicate a query
//! applies to a cell row before `LIMIT`, so a page holds only rows the
//! caller may view.
//!
//! [`can_view_cell_sql`] is the one SQL form of the predicate: `cell_list`
//! embeds it (adding the steward arm beside it), and the relation lists
//! apply it to the cell at the other end of each edge. It binds the caller
//! through a [`CellViewer`], and the role-shaped grant arm reads the
//! `caller_role_grants` CTE [`caller_role_grants_cte`] defines. Twin of
//! `fuz_app`'s `db/cell_view_sql.ts`.

use fuz_auth::{ROLE_ADMIN, RequestActorContext};
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::cell_review::{cell_review_admits_audience_sql, cell_review_admits_editor_sql};

/// The caller a view predicate binds — what
/// [`crate::cell_authz::can_view_cell`] reads off the request context, as
/// one of three variants. Twin of `fuz_app`'s `CellViewer`.
///
/// Role grants need an acting actor, so only [`Self::Actor`] carries any.
/// Build one from the context ([`Self::new`]) or from an actor and its grants
/// ([`Self::for_actor`]), which read the admin flag off the grants. The
/// default is [`Self::Anonymous`], the closed case.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CellViewer<'a> {
    /// No acting actor: admitted by the public arm alone.
    #[default]
    Anonymous,
    /// An acting actor with its active role grants.
    ///
    /// Non-exhaustive, so outside this crate it is built only by
    /// [`Self::new`] or [`Self::for_actor`], which read `is_admin` off the
    /// grants, and matched with `..`.
    #[non_exhaustive]
    Actor {
        /// The acting actor — the owner arm and the actor-shaped grant arm.
        actor_id: Uuid,
        /// Whether the actor holds the global admin role — the arm that
        /// admits every cell.
        is_admin: bool,
        /// The actor's active role grants — the role-shaped grant arm and
        /// the steward arms.
        role_grants: CellViewerRoleGrants<'a>,
    },
    /// A server-side read that filters nothing, spelled out rather than
    /// posing as an admin. For a caller that applies its own view check
    /// afterwards (the `cell_get` bundle) or acts for the server itself (a
    /// seed).
    Unrestricted,
}

/// A viewer's role grants as `(role, scope_id)` pairs (`None` = a global
/// grant), built and read only as pairs.
///
/// Stored unzipped, as the two arrays [`caller_role_grants_cte`] unnests, so
/// [`CellViewer::sql_params`] binds them without a copy; the arrays are
/// parallel by construction — `unnest` would pad the shorter with NULLs, and
/// a NULL scope reads as a global grant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CellViewerRoleGrants<'a> {
    roles: Vec<&'a str>,
    scope_ids: Vec<Option<Uuid>>,
}

impl<'a> CellViewerRoleGrants<'a> {
    /// No role grants.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            roles: Vec::new(),
            scope_ids: Vec::new(),
        }
    }

    /// The grants as `(role, scope_id)` pairs, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, Option<Uuid>)> + '_ {
        self.roles
            .iter()
            .copied()
            .zip(self.scope_ids.iter().copied())
    }
}

impl<'a> FromIterator<(&'a str, Option<Uuid>)> for CellViewerRoleGrants<'a> {
    fn from_iter<I: IntoIterator<Item = (&'a str, Option<Uuid>)>>(grants: I) -> Self {
        let (roles, scope_ids) = grants.into_iter().unzip();
        Self { roles, scope_ids }
    }
}

/// The role-grant arrays of a viewer holding none — what [`CellViewer::Anonymous`]
/// and [`CellViewer::Unrestricted`] bind.
static NO_ROLE_GRANTS: CellViewerRoleGrants<'static> = CellViewerRoleGrants::new();

impl<'a> CellViewer<'a> {
    /// The caller `auth` names — `None` is [`Self::Anonymous`], admitted by
    /// the public arm alone.
    #[must_use]
    pub fn new(auth: Option<&'a RequestActorContext>) -> Self {
        let Some(auth) = auth else {
            return Self::Anonymous;
        };
        Self::for_actor(
            auth.actor.id,
            auth.role_grants
                .iter()
                .map(|g| (g.role.as_str(), g.scope_id)),
        )
    }

    /// The actor `actor_id` holding `grants` — its active role grants as
    /// `(role, scope_id)` pairs, `None` a global grant — for a caller known
    /// by its actor and grants rather than a request context. Admin when a
    /// global [`ROLE_ADMIN`] grant is among them, as [`Self::new`] reads it.
    #[must_use]
    pub fn for_actor(
        actor_id: Uuid,
        grants: impl IntoIterator<Item = (&'a str, Option<Uuid>)>,
    ) -> Self {
        let role_grants: CellViewerRoleGrants<'a> = grants.into_iter().collect();
        let is_admin = role_grants
            .iter()
            .any(|(role, scope_id)| role == ROLE_ADMIN && scope_id.is_none());
        Self::Actor {
            actor_id,
            is_admin,
            role_grants,
        }
    }

    /// The viewer's bind values in [`CellViewerSqlParams`] order, then the
    /// [`caller_role_grants_cte`] arrays: `[is_admin, actor_id, roles,
    /// scope_ids]`.
    ///
    /// [`Self::Unrestricted`] binds the admin flag with no actor, the one arm
    /// of [`can_view_cell_sql`] that admits every cell;
    /// [`Self::Anonymous`] binds no actor, no admin flag and no role grants.
    #[must_use]
    pub fn sql_params(&self) -> [&(dyn ToSql + Sync); 4] {
        match self {
            Self::Anonymous => [
                &false,
                &None::<Uuid>,
                &NO_ROLE_GRANTS.roles,
                &NO_ROLE_GRANTS.scope_ids,
            ],
            Self::Unrestricted => [
                &true,
                &None::<Uuid>,
                &NO_ROLE_GRANTS.roles,
                &NO_ROLE_GRANTS.scope_ids,
            ],
            Self::Actor {
                actor_id,
                is_admin,
                role_grants,
            } => [
                is_admin,
                actor_id,
                &role_grants.roles,
                &role_grants.scope_ids,
            ],
        }
    }
}

/// Where a query binds the [`CellViewer`] facts [`can_view_cell_sql`] reads —
/// each a `$N` placeholder.
#[derive(Debug, Clone, Copy)]
pub struct CellViewerSqlParams<'a> {
    /// The global-admin flag (`bool`).
    pub is_admin: &'a str,
    /// The acting actor (`uuid`, NULL when anonymous) — the owner arm, and
    /// the actor-shaped grant arm.
    pub actor_id: &'a str,
}

/// The `caller_role_grants` CTE body (no `WITH`): the caller's
/// `(role, scope_id)` pairs, unnested once per query from the parallel
/// arrays at placeholders `roles` and `scope_ids`.
#[must_use]
pub fn caller_role_grants_cte(roles: &str, scope_ids: &str) -> String {
    format!(
        "caller_role_grants AS (
                 SELECT role, scope_id FROM unnest({roles}::text[], {scope_ids}::uuid[]) AS p(role, scope_id)
               )"
    )
}

/// The `cell_grant` admits-caller predicate over grant alias `g`.
///
/// An actor-shaped grant matches the actor at placeholder `actor_id`; a
/// role-shaped grant matches a `(role, scope_id)` pair in the
/// `caller_role_grants` CTE (a NULL grant `scope_id` matches any scope).
/// Mirrors `grant_admits` in [`crate::cell_authz`].
#[must_use]
pub fn cell_grant_admits_caller_sql(g: &str, actor_id: &str) -> String {
    format!(
        "(({actor_id}::uuid IS NOT NULL AND {g}.actor_id = {actor_id})
              OR ({g}.role IS NOT NULL AND EXISTS (
                    SELECT 1 FROM caller_role_grants p
                    WHERE p.role = {g}.role
                      AND ({g}.scope_id IS NULL OR p.scope_id IS NOT DISTINCT FROM {g}.scope_id)
                  )))"
    )
}

/// [`crate::cell_authz::can_view_cell`] over the cell alias `c`.
///
/// Admin, the owner, or — while the cell's `review_state` admits an audience —
/// `public` or a `cell_grant` admitting the caller, or — while it admits an
/// editor (`pending` too) — an `editor` grant admitting the caller.
///
/// Reads the caller at `params`; the grant arm needs the
/// [`caller_role_grants_cte`] in scope. Liveness (`deleted_at IS NULL`) is
/// the query's own clause, as `can_view_cell` reads a loaded live row.
#[must_use]
pub fn can_view_cell_sql(c: &str, params: CellViewerSqlParams<'_>) -> String {
    let CellViewerSqlParams { is_admin, actor_id } = params;
    let audience_admitted = cell_review_admits_audience_sql(c);
    let editor_admitted = cell_review_admits_editor_sql(c);
    let grant_admits = cell_grant_admits_caller_sql("g", actor_id);
    format!(
        "({is_admin}::bool
                 OR ({actor_id}::uuid IS NOT NULL AND {c}.created_by = {actor_id})
                 OR ({audience_admitted} AND (
                       {c}.visibility = 'public'
                       OR ({actor_id}::uuid IS NOT NULL AND EXISTS (
                             SELECT 1 FROM cell_grant g WHERE g.cell_id = {c}.id AND {grant_admits}
                           ))
                     ))
                 OR ({editor_admitted} AND {actor_id}::uuid IS NOT NULL AND EXISTS (
                       SELECT 1 FROM cell_grant g
                       WHERE g.cell_id = {c}.id AND g.level = 'editor' AND {grant_admits}
                     )))"
    )
}

#[cfg(test)]
mod tests {
    use fuz_auth::ROLE_ADMIN;
    use uuid::Uuid;

    use super::CellViewer;

    fn is_admin(viewer: &CellViewer<'_>) -> bool {
        matches!(viewer, CellViewer::Actor { is_admin: true, .. })
    }

    #[test]
    fn for_actor_reads_admin_off_a_global_admin_grant_only() {
        let actor = Uuid::from_u128(1);
        let scope = Uuid::from_u128(2);
        assert!(is_admin(&CellViewer::for_actor(
            actor,
            [(ROLE_ADMIN, None)]
        )));
        assert!(!is_admin(&CellViewer::for_actor(
            actor,
            [(ROLE_ADMIN, Some(scope))]
        )));
        assert!(!is_admin(&CellViewer::for_actor(actor, [("member", None)])));
        assert!(!is_admin(&CellViewer::for_actor(actor, [])));
    }

    #[test]
    fn for_actor_keeps_the_grant_pairs_parallel() {
        let actor = Uuid::from_u128(1);
        let scope = Uuid::from_u128(2);
        let viewer = CellViewer::for_actor(actor, [("member", Some(scope)), ("other", None)]);
        let CellViewer::Actor {
            actor_id,
            role_grants,
            ..
        } = viewer
        else {
            panic!("for_actor builds an actor viewer");
        };
        assert_eq!(actor_id, actor);
        assert_eq!(role_grants.roles, ["member", "other"]);
        assert_eq!(role_grants.scope_ids, [Some(scope), None]);
        assert_eq!(
            role_grants.iter().collect::<Vec<_>>(),
            [("member", Some(scope)), ("other", None)]
        );
    }
}
