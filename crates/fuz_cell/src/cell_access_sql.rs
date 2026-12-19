//! The cell rules in SQL.
//!
//! The view predicate a query applies to a cell row before `LIMIT`, so a page
//! holds only rows the caller may view, the caller's level on a cell, who
//! reviews a root, and the steward arm.
//!
//! [`can_view_cell_sql`] is the one SQL form of the view rule:
//! `query_cell_list` embeds it (adding the steward arm, [`cell_steward_sql`],
//! beside it), and the relation lists apply it to the cell at the other end of
//! each edge. [`cell_access_sql`] answers the caller's [`CellAccess`] on a
//! cell, its view arm that same predicate, and [`root_reviewer_sql`] who
//! reviews a root, which the steward arm and the proposal list embed.
//! [`cell_shared_with_caller_sql`] is the `shared_with: 'me'` list's rule, the
//! caller's grant footprint.
//! [`query_cell_for_viewer`](crate::cell_queries::query_cell_for_viewer)
//! reads a cell with the caller's level on it, and
//! [`query_cell_for_viewer_with_review`](crate::cell_queries::query_cell_for_viewer_with_review)
//! its review and steward arm too. Each binds the caller through a
//! [`CellViewer`], and the role-shaped arms read the `caller_role_grants` CTE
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

use crate::cell_review::{
    cell_review_admits_audience_sql, cell_review_admits_editor_sql, cell_review_is_stewardable_sql,
};

/// The caller a cell rule binds — what the rules read off the request
/// context, as one of three variants. Twin of `fuz_app`'s `CellViewer`.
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

/// Where a query binds the [`CellViewer`] facts the fragments read
/// ([`can_view_cell_sql`], [`cell_access_sql`], [`root_reviewer_sql`]) —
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
/// Admin, the owner, or — while the cell's `review_state` admits an audience —
/// `public` or a `cell_grant` admitting the caller, or — while it admits an
/// editor (`pending` too) — an `editor` grant admitting the caller.
///
/// Reads the caller at `params`; the grant arm needs the
/// [`caller_role_grants_cte`] in scope. Liveness (`deleted_at IS NULL`) is
/// the query's own clause.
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

/// A caller's level on a cell — what [`cell_access_sql`] answers.
///
/// Each level includes the ones before it: [`Self::Manage`] (the cell's deletion, visibility, grants and audit
/// timeline), [`Self::Edit`] (its content, fields and items), [`Self::View`],
/// or [`Self::None`]. Twin of TS `CellAccess`.
///
/// Compared by variant, never by order: the levels are ordered by today's
/// rules, not by the type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellAccess {
    /// No access: the caller can't view the cell. TS `'none'`.
    None,
    /// Read the cell. TS `'view'`.
    View,
    /// Edit its content, fields and items. TS `'edit'`.
    Edit,
    /// Delete it, set its visibility, manage its grants, read its audit
    /// timeline. TS `'manage'`.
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
}

/// How a caller reviews the contributions under a root — what
/// [`root_reviewer_sql`] answers.
/// Twin of TS `RootReviewer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootReviewer {
    /// Manages the root: a global admin or its owner. TS `'manager'`.
    Manager,
    /// Holds review authority alone, never the manage tier. TS `'moderator'`.
    Moderator,
}

impl RootReviewer {
    /// The reviewer's SQL text, as [`root_reviewer_sql`] answers it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manager => "manager",
            Self::Moderator => "moderator",
        }
    }

    /// Parse the SQL text; `None` for any other text, which a decoder
    /// refuses as drift.
    #[must_use]
    pub fn from_db(text: &str) -> Option<Self> {
        match text {
            "manager" => Some(Self::Manager),
            "moderator" => Some(Self::Moderator),
            _ => None,
        }
    }
}

/// The caller's [`CellAccess`] on the cell alias `c`, as a SQL text
/// expression, highest arm first:
///
/// - `'manage'` — the global admin flag, or the owner (`created_by` is the
///   acting actor). A system cell (`created_by` NULL) has no owner.
/// - `'edit'` — the cell is owned, its `review_state` admits an editor
///   ([`cell_review_admits_editor_sql`]), and an `editor` grant admits the
///   caller.
/// - `'view'` — [`can_view_cell_sql`] itself, so the level and the list
///   filter can't disagree.
/// - `'none'` otherwise.
///
/// [`CellViewer::Unrestricted`] reads as `'manage'`. Needs the
/// [`caller_role_grants_cte`] in scope; liveness is the query's own clause.
#[must_use]
pub fn cell_access_sql(c: &str, params: CellViewerSqlParams<'_>) -> String {
    let CellViewerSqlParams { is_admin, actor_id } = params;
    let editor_admitted = cell_review_admits_editor_sql(c);
    let editor_grant_admits = cell_grant_admits_caller_sql("e", actor_id);
    let can_view = can_view_cell_sql(c, params);
    format!(
        "(CASE
                 WHEN {is_admin}::bool THEN 'manage'
                 WHEN {actor_id}::uuid IS NOT NULL AND {c}.created_by = {actor_id} THEN 'manage'
                 WHEN {c}.created_by IS NOT NULL
                   AND {editor_admitted}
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

/// Who reviews the contributions under the root alias `r`, as a SQL text
/// expression.
///
/// NULL on a deleted root, which has no reviewers; on a live one `'manager'`
/// for the global admin flag or the root's owner, `'moderator'` while the
/// caller holds a role of the moderator roles at placeholder
/// `moderator_roles` scoped to the root's id (read from `caller_role_grants`;
/// a global grant of the role reviews no root), else NULL.
///
/// [`CellViewer::Unrestricted`] reads as `'manager'` on a live root. Needs
/// the [`caller_role_grants_cte`] in scope.
#[must_use]
pub fn root_reviewer_sql(
    r: &str,
    params: CellViewerSqlParams<'_>,
    moderator_roles: &str,
) -> String {
    let CellViewerSqlParams { is_admin, actor_id } = params;
    format!(
        "(CASE
                 WHEN {r}.deleted_at IS NOT NULL THEN NULL
                 WHEN {is_admin}::bool OR ({actor_id}::uuid IS NOT NULL AND {r}.created_by = {actor_id}) THEN 'manager'
                 WHEN EXISTS (
                   SELECT 1 FROM caller_role_grants m
                   WHERE m.role = ANY({moderator_roles}::text[]) AND m.scope_id = {r}.id
                 ) THEN 'moderator'
               END)"
    )
}

/// The steward arm over the cell alias `c`: the caller reviews the
/// governing root ([`root_reviewer_sql`], with the moderator roles at
/// `moderator_roles`) of a pending or rejected contribution.
///
/// Never part of the level, since a steward may lack view: `query_cell_list`
/// ORs it beside the view predicate and
/// [`query_cell_for_viewer_with_review`](crate::cell_queries::query_cell_for_viewer_with_review)
/// answers it beside the level, one text for both. NULL, not false, for a
/// cell with no review marker under a root the caller reviews, so a decoder
/// reads it as `Option<bool>`. The inner root alias is `r`, so `c` must be
/// another. Needs the [`caller_role_grants_cte`] in scope.
///
/// **Who reviews** is [`root_reviewer_sql`]: a manager of the governing root
/// (a global admin or its owner), or a moderator of it (an active grant of a
/// [`ScopeAuthority::Moderator`](fuz_auth::ScopeAuthority::Moderator) role
/// scoped to the root). A moderator reviews and reads as a steward but holds
/// no manage power, and is refused (`cell_review_own_contribution`) a
/// decision on anything its own account authored.
///
/// **Where the steward arm applies** — the reads a reviewer works from:
/// `cell_get`, `cell_review`'s mask and its output, `cell_proposal_review`'s
/// output, `cell_review_list`, the cell-scoped fact route, and
/// `cell_list`'s general predicate. A site consults it only once the level
/// is [`CellAccess::None`]. The review verbs' own root-authority check is
/// wider: it reads the root's reviewer, not the contribution's read rule, so it
/// reaches any contribution under a root the caller reviews, an admitted one
/// its author narrowed to private included.
///
/// **Where it must not** — every other read keeps the view rule alone:
/// `cell_clone` (a steward copying a contribution out from under its
/// review), the parent check on `cell_create` (a steward contributing under a
/// pending post), the relation endpoint gates,
/// [`query_cell_visible_ids`](crate::cell_queries::query_cell_visible_ids)
/// (the `cell_get` bundle), the field / item lists' SQL view filter and
/// `cell_item_move`'s slot filter, `cell_list`'s `shared_with` filter (a
/// grant footprint, not a review queue), `cell_grant_revoke`'s
/// `still_admitted` recompute, and the cell gates. Widening one of these is a
/// decision, not a sweep. Twin of `fuz_app`'s `cell_steward_sql`, where
/// `auth/cell_steward.ts` keeps these lists.
#[must_use]
pub fn cell_steward_sql(c: &str, params: CellViewerSqlParams<'_>, moderator_roles: &str) -> String {
    let actor_id = params.actor_id;
    let stewardable = cell_review_is_stewardable_sql(c);
    let reviewer = root_reviewer_sql("r", params, moderator_roles);
    format!(
        "({actor_id}::uuid IS NOT NULL AND {c}.root_id IS NOT NULL AND {stewardable}
               AND EXISTS (
                 SELECT 1 FROM cell r
                 WHERE r.id = {c}.root_id
                   AND {reviewer} IS NOT NULL
               ))"
    )
}

/// The `shared_with: 'me'` rule over the cell alias `c`.
///
/// A cell another actor owns that a `cell_grant` admits the caller at placeholder `actor_id` to —
/// a grant of any level while the cell's `review_state` admits an audience,
/// an `editor` grant while it admits an editor (a pending contribution too),
/// as in [`can_view_cell_sql`]. The caller's grant footprint, so no admin
/// bypass, no public arm and no steward arm.
///
/// One `EXISTS` with the review rule read off the grant that admits, which
/// the planner pulls up to a semi-join. Every plan still scans `cell`: the
/// role arm of [`cell_grant_admits_caller_sql`] reads every role-shaped grant.
///
/// The caller is never the owner. `IS DISTINCT FROM`, not `<>`, so a system
/// cell (NULL `created_by`) a grant admits the caller to still lists. Needs
/// the [`caller_role_grants_cte`] in scope; liveness is the query's own
/// clause.
#[must_use]
pub fn cell_shared_with_caller_sql(c: &str, actor_id: &str) -> String {
    let grant_admits = cell_grant_admits_caller_sql("g", actor_id);
    let audience_admitted = cell_review_admits_audience_sql(c);
    let editor_admitted = cell_review_admits_editor_sql(c);
    format!(
        "({actor_id}::uuid IS NOT NULL
                 AND {c}.created_by IS DISTINCT FROM {actor_id}
                 AND EXISTS (
                   SELECT 1 FROM cell_grant g
                   WHERE g.cell_id = {c}.id
                     AND {grant_admits}
                     AND ({audience_admitted}
                       OR (g.level = 'editor' AND {editor_admitted}))
                 ))"
    )
}

#[cfg(test)]
mod tests {
    use fuz_auth::ROLE_ADMIN;
    use uuid::Uuid;

    use super::{
        CellAccess, CellViewer, CellViewerSqlParams, RootReviewer, caller_role_grants_cte,
        can_view_cell_sql, cell_access_sql, cell_grant_admits_caller_sql,
        cell_shared_with_caller_sql, cell_steward_sql, root_reviewer_sql,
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
        let params = CellViewerSqlParams {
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
                "root_reviewer_sql('c', {is_admin: '$2', actor_id: '$3'}, '$6')",
                root_reviewer_sql("c", params, "$6"),
            ),
            (
                "cell_steward_sql('c', {is_admin: '$2', actor_id: '$3'}, '$6')",
                cell_steward_sql("c", params, "$6"),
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
    fn access_and_reviewer_texts_round_trip() {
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
        for reviewer in [RootReviewer::Manager, RootReviewer::Moderator] {
            assert_eq!(RootReviewer::from_db(reviewer.as_str()), Some(reviewer));
        }
        assert_eq!(RootReviewer::from_db("steward"), None);
    }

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
