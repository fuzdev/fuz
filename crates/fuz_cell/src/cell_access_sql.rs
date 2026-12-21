//! The cell rules in SQL.
//!
//! The view predicate a query applies to a cell row before `LIMIT`, so a page
//! holds only rows the caller may view, and the caller's level on a cell.
//!
//! [`can_view_cell_sql`] is the one SQL form of the view rule:
//! `query_cell_list` embeds it, and the relation lists apply it to the cell at
//! the other end of each edge. [`cell_access_sql`] answers the caller's
//! [`CellAccess`] on a cell, its view arm that same predicate.
//! [`cell_shared_with_caller_sql`] is the `shared_with: 'me'` list's rule, the
//! caller's grant footprint.
//! [`query_cell_for_caller`](crate::cell_queries::query_cell_for_caller)
//! reads a cell with the caller's level on it. Each binds the caller through a
//! [`CellCaller`], and the role-shaped arms read the `caller_role_grants` CTE
//! [`caller_role_grants_cte`] defines.
//!
//! Twin of `fuz_app`'s `db/cell_access_sql.ts`. The fragments' texts are held
//! to `fuz_app`'s renders by `cell_access_fragments.sql`, a byte copy of the
//! file `fuz_app` generates: each fragment rendered at fixed arguments and
//! normalized (whitespace runs collapsed to one space, none after `(` or
//! before `)`), which this module's unit test renders and compares.

use fuz_auth::{ROLE_ADMIN, RequestActorContext};
use tokio_postgres::types::ToSql;
use uuid::Uuid;

/// The caller a cell rule binds — what the rules read off the request
/// context, as one of three variants. Twin of `fuz_app`'s `CellCaller`.
///
/// Role grants need an acting actor, so only [`Self::Actor`] carries any.
/// Build one from the context ([`Self::new`]) or from an actor and its grants
/// ([`Self::for_actor`]), which read the admin flag off the grants. The
/// default is [`Self::Anonymous`], the closed case.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CellCaller<'a> {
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
        /// The actor's active role grants — the role-shaped grant arm.
        role_grants: CellCallerRoleGrants<'a>,
    },
    /// A server-side read that filters nothing, spelled out rather than
    /// posing as an admin, for a caller that acts for the server itself (a
    /// seed). A request's read binds its own caller instead.
    Unrestricted,
}

/// A caller's role grants as `(role, scope_id)` pairs (`None` = a global
/// grant), built and read only as pairs.
///
/// Stored unzipped, as the two arrays [`caller_role_grants_cte`] unnests, so
/// [`CellCaller::sql_params`] binds them without a copy; the arrays are
/// parallel by construction — `unnest` would pad the shorter with NULLs, and
/// a NULL scope reads as a global grant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CellCallerRoleGrants<'a> {
    roles: Vec<&'a str>,
    scope_ids: Vec<Option<Uuid>>,
}

impl<'a> CellCallerRoleGrants<'a> {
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

impl<'a> FromIterator<(&'a str, Option<Uuid>)> for CellCallerRoleGrants<'a> {
    fn from_iter<I: IntoIterator<Item = (&'a str, Option<Uuid>)>>(grants: I) -> Self {
        let (roles, scope_ids) = grants.into_iter().unzip();
        Self { roles, scope_ids }
    }
}

/// The role-grant arrays of a caller holding none — what [`CellCaller::Anonymous`]
/// and [`CellCaller::Unrestricted`] bind.
static NO_ROLE_GRANTS: CellCallerRoleGrants<'static> = CellCallerRoleGrants::new();

impl<'a> CellCaller<'a> {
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
        let role_grants: CellCallerRoleGrants<'a> = grants.into_iter().collect();
        let is_admin = role_grants
            .iter()
            .any(|(role, scope_id)| role == ROLE_ADMIN && scope_id.is_none());
        Self::Actor {
            actor_id,
            is_admin,
            role_grants,
        }
    }

    /// The caller's bind values in [`CellCallerSqlParams`] order, then the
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

/// Where a query binds the [`CellCaller`] facts the fragments read
/// ([`can_view_cell_sql`], [`cell_access_sql`]) —
/// each a `$N` placeholder.
#[derive(Debug, Clone, Copy)]
pub struct CellCallerSqlParams<'a> {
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

/// The view rule over the cell alias `c`.
///
/// Admin, the owner, `public`, or a `cell_grant` admitting the caller.
///
/// Reads the caller at `params`; the grant arm needs the
/// [`caller_role_grants_cte`] in scope. Liveness (`deleted_at IS NULL`) is
/// the query's own clause.
#[must_use]
pub fn can_view_cell_sql(c: &str, params: CellCallerSqlParams<'_>) -> String {
    let CellCallerSqlParams { is_admin, actor_id } = params;
    let grant_admits = cell_grant_admits_caller_sql("g", actor_id);
    format!(
        "({is_admin}::bool
                 OR ({actor_id}::uuid IS NOT NULL AND {c}.created_by = {actor_id})
                 OR {c}.visibility = 'public'
                 OR ({actor_id}::uuid IS NOT NULL AND EXISTS (
                       SELECT 1 FROM cell_grant g WHERE g.cell_id = {c}.id AND {grant_admits}
                     )))"
    )
}

/// A caller's level on a cell — what [`cell_access_sql`] answers.
///
/// Each level includes the ones before it: [`Self::Manage`] (the cell's
/// deletion, visibility and grants), [`Self::Edit`] (its content, fields and
/// members), [`Self::View`], or [`Self::None`]. Twin of TS `CellAccess`. The
/// cell's audit timeline is no level's: only a global `admin` reads it
/// (`cell_audit_list`).
///
/// Compared by variant, never by order: the levels are ordered by today's
/// rules, not by the type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellAccess {
    /// No access: the caller can't view the cell. TS `'none'`.
    None,
    /// Read the cell. TS `'view'`.
    View,
    /// Edit its content, fields and members. TS `'edit'`.
    Edit,
    /// Delete it, set its visibility, manage its grants. TS `'manage'`.
    Manage,
}

impl CellAccess {
    /// The level's SQL text, as [`cell_access_sql`] answers it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::View => "view",
            Self::Edit => "edit",
            Self::Manage => "manage",
        }
    }

    /// Parse the SQL text; `None` for any other text, which a decoder
    /// refuses as drift.
    #[must_use]
    pub fn from_db(text: &str) -> Option<Self> {
        match text {
            "none" => Some(Self::None),
            "view" => Some(Self::View),
            "edit" => Some(Self::Edit),
            "manage" => Some(Self::Manage),
            _ => None,
        }
    }

    /// Whether the level reaches edit: [`Self::Edit`] or [`Self::Manage`],
    /// what the write gates and `cell_get`'s `can_edit` ask. Twin of TS
    /// `cell_access_edits`.
    #[must_use]
    pub const fn edits(self) -> bool {
        matches!(self, Self::Edit | Self::Manage)
    }
}

/// The caller's [`CellAccess`] on the cell alias `c`, as a SQL text
/// expression, highest arm first:
///
/// - `'manage'` — the global admin flag, or the owner (`created_by` is the
///   acting actor). A system cell (`created_by` NULL) has no owner.
/// - `'edit'` — the cell is owned and an `editor` grant admits the caller.
/// - `'view'` — [`can_view_cell_sql`] itself, so the level and the list
///   filter can't disagree.
/// - `'none'` otherwise.
///
/// [`CellCaller::Unrestricted`] reads as `'manage'`. Needs the
/// [`caller_role_grants_cte`] in scope; liveness is the query's own clause.
#[must_use]
pub fn cell_access_sql(c: &str, params: CellCallerSqlParams<'_>) -> String {
    let CellCallerSqlParams { is_admin, actor_id } = params;
    let editor_grant_admits = cell_grant_admits_caller_sql("e", actor_id);
    let can_view = can_view_cell_sql(c, params);
    format!(
        "(CASE
                 WHEN {is_admin}::bool THEN 'manage'
                 WHEN {actor_id}::uuid IS NOT NULL AND {c}.created_by = {actor_id} THEN 'manage'
                 WHEN {c}.created_by IS NOT NULL
                   AND EXISTS (
                     SELECT 1 FROM cell_grant e
                     WHERE e.cell_id = {c}.id AND e.level = 'editor'
                       AND {editor_grant_admits}
                   ) THEN 'edit'
                 WHEN {can_view} THEN 'view'
                 ELSE 'none'
               END)"
    )
}

/// The `shared_with: 'me'` rule over the cell alias `c`.
///
/// A cell another actor owns that a `cell_grant` admits the caller at
/// placeholder `actor_id` to, by a grant of any level, as in
/// [`can_view_cell_sql`]. The caller's grant footprint, so no admin bypass and
/// no public arm.
///
/// One `EXISTS`, which the planner pulls up to a semi-join. Every plan still scans `cell`: the
/// role arm of [`cell_grant_admits_caller_sql`] reads every role-shaped grant.
///
/// The caller is never the owner. `IS DISTINCT FROM`, not `<>`, so a system
/// cell (NULL `created_by`) a grant admits the caller to still lists. Needs
/// the [`caller_role_grants_cte`] in scope; liveness is the query's own
/// clause.
#[must_use]
pub fn cell_shared_with_caller_sql(c: &str, actor_id: &str) -> String {
    let grant_admits = cell_grant_admits_caller_sql("g", actor_id);
    format!(
        "({actor_id}::uuid IS NOT NULL
                 AND {c}.created_by IS DISTINCT FROM {actor_id}
                 AND EXISTS (
                   SELECT 1 FROM cell_grant g
                   WHERE g.cell_id = {c}.id
                     AND {grant_admits}
                 ))"
    )
}

#[cfg(test)]
mod tests {
    use fuz_auth::ROLE_ADMIN;
    use uuid::Uuid;

    use super::{
        CellAccess, CellCaller, CellCallerSqlParams, caller_role_grants_cte, can_view_cell_sql,
        cell_access_sql, cell_grant_admits_caller_sql, cell_shared_with_caller_sql,
    };

    /// `fuz_app`'s render of the fragments, copied byte for byte.
    const RENDERED: &str = include_str!("cell_access_fragments.sql");

    /// A fragment's text on one line, as the rendered file stores it: every
    /// whitespace run collapsed to one space, none after `(` or before `)`,
    /// trimmed. Never strips all whitespace, which could merge identifiers.
    fn normalize_sql(sql: &str) -> String {
        let collapsed = sql.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut out = String::with_capacity(collapsed.len());
        let mut chars = collapsed.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == ' ' && (out.ends_with('(') || chars.peek() == Some(&')')) {
                continue;
            }
            out.push(ch);
        }
        out
    }

    /// The rendered file's entries as `(call, text)`: a `-- <call>` line, then
    /// the text on the next. The header's `-- generated` line is skipped.
    fn rendered_entries(rendered: &str) -> Vec<(&str, &str)> {
        let mut entries = Vec::new();
        let mut lines = rendered
            .lines()
            .filter(|line| !line.starts_with("-- generated "));
        while let Some(line) = lines.next() {
            let call = line
                .strip_prefix("-- ")
                .unwrap_or_else(|| panic!("expected a `-- <call>` line, got {line:?}"));
            let text = lines
                .next()
                .unwrap_or_else(|| panic!("no text after `-- {call}`"));
            entries.push((call, text));
        }
        entries
    }

    #[test]
    fn normalize_sql_drops_space_inside_parens_and_is_idempotent() {
        assert_eq!(normalize_sql("( (a\n\t AND  b ) )"), "((a AND b))");
        let once = normalize_sql("  (CASE\n WHEN x THEN 'y'\n END)  ");
        assert_eq!(once, "(CASE WHEN x THEN 'y' END)");
        assert_eq!(normalize_sql(&once), once);
    }

    #[test]
    fn the_fragments_render_the_committed_twin_text() {
        // the one read's placeholders, as fuz_app's generator renders them
        let params = CellCallerSqlParams {
            is_admin: "$2",
            actor_id: "$3",
        };
        let ours = [
            (
                "caller_role_grants_cte('$4', '$5')",
                caller_role_grants_cte("$4", "$5"),
            ),
            (
                "cell_grant_admits_caller_sql('g', '$3')",
                cell_grant_admits_caller_sql("g", "$3"),
            ),
            (
                "can_view_cell_sql('c', {is_admin: '$2', actor_id: '$3'})",
                can_view_cell_sql("c", params),
            ),
            (
                "cell_access_sql('c', {is_admin: '$2', actor_id: '$3'})",
                cell_access_sql("c", params),
            ),
            (
                "cell_shared_with_caller_sql('c', '$7')",
                cell_shared_with_caller_sql("c", "$7"),
            ),
        ];
        let theirs = rendered_entries(RENDERED);
        assert_eq!(
            theirs.iter().map(|(call, _)| *call).collect::<Vec<_>>(),
            ours.iter().map(|(call, _)| *call).collect::<Vec<_>>(),
            "the rendered file names the fragments this module renders, in order"
        );
        for ((call, text), (_, ours)) in theirs.iter().zip(&ours) {
            assert_eq!(
                normalize_sql(ours),
                *text,
                "`{call}` renders other than fuz_app's text"
            );
        }
    }

    #[test]
    fn access_texts_round_trip() {
        for access in [
            CellAccess::None,
            CellAccess::View,
            CellAccess::Edit,
            CellAccess::Manage,
        ] {
            assert_eq!(CellAccess::from_db(access.as_str()), Some(access));
        }
        assert_eq!(CellAccess::from_db("admin"), None);
        assert_eq!(CellAccess::from_db("Manage"), None);
    }

    fn is_admin(caller: &CellCaller<'_>) -> bool {
        matches!(caller, CellCaller::Actor { is_admin: true, .. })
    }

    #[test]
    fn for_actor_reads_admin_off_a_global_admin_grant_only() {
        let actor = Uuid::from_u128(1);
        let scope = Uuid::from_u128(2);
        assert!(is_admin(&CellCaller::for_actor(
            actor,
            [(ROLE_ADMIN, None)]
        )));
        assert!(!is_admin(&CellCaller::for_actor(
            actor,
            [(ROLE_ADMIN, Some(scope))]
        )));
        assert!(!is_admin(&CellCaller::for_actor(actor, [("member", None)])));
        assert!(!is_admin(&CellCaller::for_actor(actor, [])));
    }

    #[test]
    fn for_actor_keeps_the_grant_pairs_parallel() {
        let actor = Uuid::from_u128(1);
        let scope = Uuid::from_u128(2);
        let caller = CellCaller::for_actor(actor, [("member", Some(scope)), ("other", None)]);
        let CellCaller::Actor {
            actor_id,
            role_grants,
            ..
        } = caller
        else {
            panic!("for_actor builds an actor caller");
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
