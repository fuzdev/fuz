//! Cell view / edit / manage authorization — pure predicates over
//! `(auth, cell, grants)`.
//!
//! Mirrors `fuz_app`'s `auth/cell_authorize.ts` three tiers. The caller
//! loads the cell's `cell_grant` rows out-of-band (via
//! [`crate::cell_grant_queries::query_cell_grant_list_for_cell`]) and
//! passes them to the view / edit predicates; `None` skips the grant
//! branch (unauthenticated callers, or callers that know no grant could
//! admit).
//!
//! - [`can_view_cell`] — admin / owner / public / any `viewer`+ grant, the
//!   public and grant arms only while the cell's `review_state` admits an
//!   audience ([`crate::cell_review`]: unreviewed or `admitted`), and an
//!   `editor` grant on a `pending` cell too (editor admission).
//! - [`can_edit_cell`] — admin / owner / `editor` grant, the grant arm only
//!   while the cell's `review_state` admits an editor (any marker but
//!   `rejected`). NULL `created_by` is admin-only (system-origin
//!   defense-in-depth) — grants do NOT bypass that guard.
//! - [`can_manage_cell`] — admin / owner only. Not delegable, not a grant
//!   level. Gates `cell_delete`, `visibility` writes + all grant management.
//!   Grants are not consulted.
//! - [`root_reviewer`] — whether `auth` reviews the contributions under a
//!   root: [`RootReviewer::Manager`] ([`can_manage_cell`] on the root) or
//!   [`RootReviewer::Moderator`] (an active grant of a
//!   [`ScopeAuthority::Moderator`](fuz_auth::ScopeAuthority::Moderator) role
//!   scoped to the live root). A moderator reviews but never manages.
//! - [`can_steward_cell`] — a reviewer of the governing root
//!   ([`root_reviewer`]) reading a pending or rejected contribution under it.
//!   A separate read arm beside [`can_view_cell`], composed only at the
//!   surfaces a reviewer works from ([`crate::cell_steward`] names them).
//!
//! The admin bypass on every tier is the **global** `admin` grant
//! (`has_scoped_role(ROLE_ADMIN, None)`): a scoped `admin` row — which no
//! grant path mints, builtin roles being global-only — is no bypass. It still
//! matches a `cell_grant` naming `admin`, as any held role does.
//!
//! Grant-admit: actor-shaped grants match `auth.actor.id`; role-shaped
//! grants match a held `role_grant` with the same role and either a matching
//! `scope_id` or `scope_id IS NULL` (any scope). `RequestActorContext`'s
//! `role_grants` are already active-filtered at load, so expiry is not
//! judged again here, as on the TS twin.
//!
//! Unauthenticated callers pass `None` for `auth`; only the `public`
//! branch admits them (view) — edit / manage are always denied.
//!
//! Review gates the audience: a cell's effective audience is its
//! visibility or grants **and** its admission, so a pending, rejected, or
//! unknown-marker contribution is readable through [`can_view_cell`] by its
//! owner, a global admin, and — while `pending` — its `editor` grant holders
//! alone, whatever its `visibility` or `viewer` grants say. The `editor`
//! grant arm of [`can_edit_cell`] follows editor admission; the owner, admin,
//! and manage arms don't consult review.

use fuz_auth::{ROLE_ADMIN, RequestActorContext, RoleRegistry};

use crate::cell_grant_schema::{CellGrantLevel, CellGrantRow};
use crate::cell_review::{
    cell_review_admits_audience, cell_review_admits_editor, cell_review_is_stewardable,
};
use crate::cell_schema::{CellRow, CellViewFacts, CellVisibility};

/// Whether `auth` owns `cell` — the implicit manage tier below admin.
///
/// Owner is the `cell.created_by` actor. NULL `created_by` (system
/// origin) is never owned; the explicit guard keeps that a load-bearing
/// property rather than relying on equality against a missing value.
fn is_owner<T: CellViewFacts + ?Sized>(auth: &RequestActorContext, cell: &T) -> bool {
    cell.created_by() == Some(auth.actor.id)
}

/// Whether any grant in `grants` admits `auth` at `required_level`.
///
/// `None` short-circuits to false (caller skipped the load — no grant
/// could admit). Actor-shaped grants match the resolved actor; role-shaped
/// grants match a held `role_grant` with the same role and either a matching
/// `scope_id` or a NULL (any-scope) grant `scope_id`. `required_level ==
/// Editor` filters out viewer-level grants up front.
fn grant_admits(
    auth: &RequestActorContext,
    grants: Option<&[CellGrantRow]>,
    required_level: CellGrantLevel,
) -> bool {
    let Some(grants) = grants else { return false };
    for g in grants {
        if required_level == CellGrantLevel::Editor && g.level != CellGrantLevel::Editor {
            continue;
        }
        if let Some(actor_id) = g.actor_id {
            if actor_id == auth.actor.id {
                return true;
            }
            continue;
        }
        // Role-shaped: the table CHECK guarantees `role IS NOT NULL` here.
        if let Some(role) = &g.role
            && auth
                .role_grants
                .iter()
                .any(|p| &p.role == role && (g.scope_id.is_none() || p.scope_id == g.scope_id))
        {
            return true;
        }
    }
    false
}

/// View authorization: admin, the owner, a `public` cell (incl.
/// unauthenticated callers), or any `viewer`+ grant.
///
/// The public and grant arms also require the cell's `review_state` to admit
/// an audience ([`cell_review_admits_audience`]) — a pending or rejected
/// contribution stays with its owner and admins even when public or
/// granted — except that an `editor` grant reads a `pending` cell too
/// ([`cell_review_admits_editor`]), as it may edit one. The admin and
/// owner arms don't consult review.
///
/// Reads only the [`CellViewFacts`], so a full [`CellRow`] and the narrow
/// [`crate::cell_schema::CellViewRow`] both answer it.
#[must_use]
pub fn can_view_cell<T: CellViewFacts + ?Sized>(
    auth: Option<&RequestActorContext>,
    cell: &T,
    grants: Option<&[CellGrantRow]>,
) -> bool {
    if let Some(auth) = auth
        && auth.has_scoped_role(ROLE_ADMIN, None)
    {
        return true;
    }
    if auth.is_some_and(|auth| is_owner(auth, cell)) {
        return true;
    }
    let review_state = cell.review_state();
    if cell_review_admits_audience(review_state) {
        if cell.visibility() == CellVisibility::Public {
            return true;
        }
        let Some(auth) = auth else { return false };
        return grant_admits(auth, grants, CellGrantLevel::Viewer);
    }
    let Some(auth) = auth else { return false };
    cell_review_admits_editor(review_state) && grant_admits(auth, grants, CellGrantLevel::Editor)
}

/// Edit authorization: admin, owner, or an `editor` grant. Unauthenticated
/// callers can never edit. NULL `created_by` is admin-only — `editor`
/// grants do NOT bypass that guard.
///
/// The grant arm requires the cell's `review_state` to admit an editor
/// ([`cell_review_admits_editor`] — unreviewed, `admitted`, or
/// `pending`): it edits a contribution awaiting review as one admitted, and
/// stops admitting once it is rejected, for writes as for reads (every write
/// verb echoes or reveals the row it touched).
#[must_use]
pub fn can_edit_cell(
    auth: Option<&RequestActorContext>,
    cell: &CellRow,
    grants: Option<&[CellGrantRow]>,
) -> bool {
    let Some(auth) = auth else { return false };
    if auth.has_scoped_role(ROLE_ADMIN, None) {
        return true;
    }
    // Explicit: NULL `created_by` (system origin) is admin-only — grants
    // never admit edit on a system cell.
    if cell.created_by.is_none() {
        return false;
    }
    is_owner(auth, cell)
        || (cell_review_admits_editor(cell.review_state.as_deref())
            && grant_admits(auth, grants, CellGrantLevel::Editor))
}

/// How a caller reviews the contributions under a root — what
/// [`root_reviewer`] answers. Mirrors TS `RootReviewer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootReviewer {
    /// Manages the root ([`can_manage_cell`]): a global admin or its owner.
    /// TS `'manager'`.
    Manager,
    /// Holds review authority alone, never the manage tier. TS `'moderator'`.
    Moderator,
}

/// Whether, and how, `auth` reviews the contributions under `root`.
///
/// - [`RootReviewer::Manager`] when [`can_manage_cell`] admits `auth` on
///   `root` (a global admin or the root's owner).
/// - [`RootReviewer::Moderator`] when `root` is live and `auth` holds an
///   active grant of a [`RoleRegistry::moderator_roles`] role scoped to
///   `root.id`. Only a scoped grant counts: a global grant row of a moderator
///   role (which the grant verbs refuse, but a lower writer may leave) confers
///   authority over no root. The arm doesn't go through the owner check, so a
///   root with a NULL `created_by` is moderatable.
/// - `None` otherwise, unauthenticated callers included.
///
/// Mirrors TS `root_reviewer`.
#[must_use]
pub fn root_reviewer(
    auth: Option<&RequestActorContext>,
    root: &CellRow,
    roles: &RoleRegistry,
) -> Option<RootReviewer> {
    let auth = auth?;
    if can_manage_cell(Some(auth), root) {
        return Some(RootReviewer::Manager);
    }
    if root.deleted_at.is_none() && auth.has_any_scoped_role(roles.moderator_roles(), Some(root.id))
    {
        return Some(RootReviewer::Moderator);
    }
    None
}

/// Steward authorization: whether `auth` reviews under `root` — the
/// governing root of `cell` — and `cell` is a pending or rejected
/// contribution under it.
///
/// The reviewer's read of a contribution its audience can't see: true when
/// `cell.root_id` is `root`, `cell.review_state` is exactly `pending` or
/// `rejected` ([`cell_review_is_stewardable`]), `root` is not soft-deleted,
/// and [`root_reviewer`] admits `auth` on `root` (a global admin, the root's
/// owner, or a moderator of the root). Unauthenticated callers are never
/// stewards. An admitted contribution later narrowed to private is not
/// stewarded — it reads like any cell its author narrowed.
///
/// Not part of [`can_view_cell`]: the steward arm admits only where a
/// reviewer works ([`crate::cell_steward`] names the sites), so the relation
/// gates, clone, contribution parents, and the grant paths keep the narrower
/// predicate. The review queues' SQL steward arm
/// ([`crate::cell_queries::query_cell_list`],
/// [`crate::cell_proposal_queries::query_cell_proposal_list`]) is its twin.
#[must_use]
pub fn can_steward_cell(
    auth: Option<&RequestActorContext>,
    cell: &CellRow,
    root: &CellRow,
    roles: &RoleRegistry,
) -> bool {
    auth.is_some()
        && cell.root_id == Some(root.id)
        && cell_review_is_stewardable(cell.review_state.as_deref())
        && root.deleted_at.is_none()
        && root_reviewer(auth, root, roles).is_some()
}

/// Manage authorization: admin or owner. Gates `cell_delete`, `visibility`
/// writes, all grant management, and the per-cell audit timeline. Not
/// delegable, not a grant level.
#[must_use]
pub fn can_manage_cell(auth: Option<&RequestActorContext>, cell: &CellRow) -> bool {
    let Some(auth) = auth else { return false };
    if auth.has_scoped_role(ROLE_ADMIN, None) {
        return true;
    }
    is_owner(auth, cell)
}

#[cfg(test)]
mod tests {
    use fuz_auth::{AccountRow, ActorRow, RequestActorContext};
    use serde_json::json;
    use uuid::Uuid;

    use fuz_auth::{
        GrantPath, RoleRegistry, RoleSpec, ScopeAuthority, ScopeKindRegistry, ScopeKindSpec,
    };

    use super::{
        RootReviewer, can_edit_cell, can_manage_cell, can_steward_cell, can_view_cell,
        root_reviewer,
    };
    use crate::cell_grant_schema::{CellGrantLevel, CellGrantRow};
    use crate::cell_schema::{CellRow, CellVisibility};
    use crate::cell_scope::CellScopeExists;

    /// Build a `RequestActorContext` with the given actor id and global
    /// (unscoped) role grants.
    fn actor_ctx(actor_id: Uuid, roles: &[&str]) -> RequestActorContext {
        let account_id = Uuid::new_v4();
        RequestActorContext {
            account: AccountRow {
                id: account_id,
                username: "u".to_owned(),
            },
            actor: ActorRow {
                id: actor_id,
                account_id,
                name: "a".to_owned(),
            },
            role_grants: roles
                .iter()
                .map(|r| fuz_auth::RoleGrantRow {
                    id: Uuid::new_v4(),
                    actor_id,
                    role: (*r).to_owned(),
                    scope_id: None,
                })
                .collect(),
        }
    }

    /// An actor-shaped grant row at `level` admitting `actor_id`.
    fn actor_grant(cell_id: Uuid, actor_id: Uuid, level: CellGrantLevel) -> CellGrantRow {
        CellGrantRow {
            id: Uuid::new_v4(),
            cell_id,
            level,
            actor_id: Some(actor_id),
            role: None,
            scope_id: None,
            granted_by: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
        }
    }

    /// A role-shaped grant row at `level` for `(role, scope_id?)`.
    fn role_grant_row(
        cell_id: Uuid,
        role: &str,
        scope_id: Option<Uuid>,
        level: CellGrantLevel,
    ) -> CellGrantRow {
        CellGrantRow {
            id: Uuid::new_v4(),
            cell_id,
            level,
            actor_id: None,
            role: Some(role.to_owned()),
            scope_id,
            granted_by: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
        }
    }

    fn cell(visibility: CellVisibility, created_by: Option<Uuid>) -> CellRow {
        CellRow {
            id: Uuid::new_v4(),
            data: json!({}),
            kind: Some("note".to_owned()),
            visibility,
            path: None,
            refs: None,
            parent_id: None,
            root_id: None,
            review_state: None,
            revision: 0,
            policy: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: None,
            deleted_at: None,
            created_by,
            updated_by: None,
            grant_count: 0,
        }
    }

    #[test]
    fn anonymous_views_only_public() {
        let owner = Uuid::new_v4();
        assert!(can_view_cell(
            None,
            &cell(CellVisibility::Public, Some(owner)),
            None
        ));
        assert!(!can_view_cell(
            None,
            &cell(CellVisibility::Private, Some(owner)),
            None
        ));
        // Anonymous never edits / manages.
        assert!(!can_edit_cell(
            None,
            &cell(CellVisibility::Public, Some(owner)),
            None
        ));
        assert!(!can_manage_cell(
            None,
            &cell(CellVisibility::Public, Some(owner))
        ));
    }

    #[test]
    fn owner_views_edits_manages_own_private_cell() {
        let owner = Uuid::new_v4();
        let ctx = actor_ctx(owner, &[]);
        let c = cell(CellVisibility::Private, Some(owner));
        assert!(can_view_cell(Some(&ctx), &c, None));
        assert!(can_edit_cell(Some(&ctx), &c, None));
        assert!(can_manage_cell(Some(&ctx), &c));
    }

    #[test]
    fn non_owner_authed_caller_cannot_edit_public_cell() {
        let owner = Uuid::new_v4();
        let stranger = actor_ctx(Uuid::new_v4(), &[]);
        let c = cell(CellVisibility::Public, Some(owner));
        // Can view (public) but not edit / manage (not owner, not admin).
        assert!(can_view_cell(Some(&stranger), &c, None));
        assert!(!can_edit_cell(Some(&stranger), &c, None));
        assert!(!can_manage_cell(Some(&stranger), &c));
    }

    #[test]
    fn admin_views_edits_manages_any_cell() {
        let admin = actor_ctx(Uuid::new_v4(), &[fuz_auth::ROLE_ADMIN]);
        let c = cell(CellVisibility::Private, Some(Uuid::new_v4()));
        assert!(can_view_cell(Some(&admin), &c, None));
        assert!(can_edit_cell(Some(&admin), &c, None));
        assert!(can_manage_cell(Some(&admin), &c));
    }

    /// The admin bypass is the **global** grant: a scoped `admin` row (legacy
    /// data — no grant path mints one) views, edits, and manages nothing it
    /// couldn't without it.
    #[test]
    fn scoped_admin_gets_no_admin_bypass() {
        let mut scoped_admin = actor_ctx(Uuid::new_v4(), &[]);
        let owner = Uuid::new_v4();
        let private = cell(CellVisibility::Private, Some(owner));
        scoped_admin.role_grants.push(fuz_auth::RoleGrantRow {
            id: Uuid::new_v4(),
            actor_id: scoped_admin.actor.id,
            role: fuz_auth::ROLE_ADMIN.to_owned(),
            scope_id: Some(private.id),
        });
        assert!(!can_view_cell(Some(&scoped_admin), &private, None));
        assert!(!can_edit_cell(Some(&scoped_admin), &private, None));
        assert!(!can_manage_cell(Some(&scoped_admin), &private));
        // The system-origin guard holds too: a NULL `created_by` cell stays
        // global-admin-only for edit.
        let system = cell(CellVisibility::Public, None);
        assert!(!can_edit_cell(Some(&scoped_admin), &system, None));
    }

    #[test]
    fn system_origin_null_created_by_is_admin_only_for_edit() {
        let someone = actor_ctx(Uuid::new_v4(), &[]);
        let admin = actor_ctx(Uuid::new_v4(), &[fuz_auth::ROLE_ADMIN]);
        let c = cell(CellVisibility::Public, None);
        // Public ⇒ anyone views; but NULL created_by edits are admin-only.
        assert!(can_view_cell(Some(&someone), &c, None));
        assert!(!can_edit_cell(Some(&someone), &c, None));
        assert!(!can_manage_cell(Some(&someone), &c));
        assert!(can_edit_cell(Some(&admin), &c, None));
    }

    #[test]
    fn actor_viewer_grant_admits_view_only() {
        let viewer = actor_ctx(Uuid::new_v4(), &[]);
        let c = cell(CellVisibility::Private, Some(Uuid::new_v4()));
        let grants = [actor_grant(c.id, viewer.actor.id, CellGrantLevel::Viewer)];
        // Viewer grant admits view but never edit; never manage (grant-free).
        assert!(can_view_cell(Some(&viewer), &c, Some(&grants)));
        assert!(!can_edit_cell(Some(&viewer), &c, Some(&grants)));
        assert!(!can_manage_cell(Some(&viewer), &c));
        // Without the grant list (None), the same caller is denied.
        assert!(!can_view_cell(Some(&viewer), &c, None));
    }

    #[test]
    fn actor_editor_grant_admits_view_and_edit_not_manage() {
        let editor = actor_ctx(Uuid::new_v4(), &[]);
        let c = cell(CellVisibility::Private, Some(Uuid::new_v4()));
        let grants = [actor_grant(c.id, editor.actor.id, CellGrantLevel::Editor)];
        assert!(can_view_cell(Some(&editor), &c, Some(&grants)));
        assert!(can_edit_cell(Some(&editor), &c, Some(&grants)));
        // Editor grant is NOT the manage tier — visibility / grant writes stay closed.
        assert!(!can_manage_cell(Some(&editor), &c));
    }

    #[test]
    fn editor_grant_does_not_bypass_system_origin_guard() {
        let editor = actor_ctx(Uuid::new_v4(), &[]);
        let c = cell(CellVisibility::Private, None); // system origin
        let grants = [actor_grant(c.id, editor.actor.id, CellGrantLevel::Editor)];
        // Edit is admin-only on NULL created_by — the editor grant can't admit it.
        assert!(!can_edit_cell(Some(&editor), &c, Some(&grants)));
        // It still admits view (the system guard is edit/manage-specific).
        assert!(can_view_cell(Some(&editor), &c, Some(&grants)));
    }

    #[test]
    fn role_grant_admits_by_role_and_scope() {
        let scope = Uuid::new_v4();
        let teacher = actor_ctx(Uuid::new_v4(), &[]);
        // Give the actor a scoped `teacher` role_grant matching the grant scope.
        let mut scoped = teacher;
        scoped.role_grants.push(fuz_auth::RoleGrantRow {
            id: Uuid::new_v4(),
            actor_id: scoped.actor.id,
            role: "teacher".to_owned(),
            scope_id: Some(scope),
        });
        let c = cell(CellVisibility::Private, Some(Uuid::new_v4()));

        // Exact-scope role grant admits.
        let scoped_grant = [role_grant_row(
            c.id,
            "teacher",
            Some(scope),
            CellGrantLevel::Viewer,
        )];
        assert!(can_view_cell(Some(&scoped), &c, Some(&scoped_grant)));

        // Any-scope (NULL) role grant admits any holder of the role.
        let any_scope = [role_grant_row(
            c.id,
            "teacher",
            None,
            CellGrantLevel::Viewer,
        )];
        assert!(can_view_cell(Some(&scoped), &c, Some(&any_scope)));

        // A different scope does NOT admit.
        let other = [role_grant_row(
            c.id,
            "teacher",
            Some(Uuid::new_v4()),
            CellGrantLevel::Viewer,
        )];
        assert!(!can_view_cell(Some(&scoped), &c, Some(&other)));

        // A role the actor doesn't hold does NOT admit.
        let unheld = [role_grant_row(
            c.id,
            "principal",
            None,
            CellGrantLevel::Viewer,
        )];
        assert!(!can_view_cell(Some(&scoped), &c, Some(&unheld)));
    }

    /// The review states the read arms are tabled over: `None`
    /// (unreviewed), the three literals, and a marker no rule names.
    const MODERATIONS: [Option<&str>; 5] = [
        None,
        Some("admitted"),
        Some("pending"),
        Some("rejected"),
        Some("unknown"),
    ];

    fn admits_audience(review_state: Option<&str>) -> bool {
        matches!(review_state, None | Some("admitted"))
    }

    fn admits_editor(review_state: Option<&str>) -> bool {
        matches!(review_state, None | Some("admitted" | "pending"))
    }

    /// The read invariant: a cell's effective audience is its visibility or
    /// grants **and** its review admission. Public and `viewer` grant arms
    /// are gated on audience admission (an allowlist — an unknown marker
    /// admits nothing), an `editor` grant on editor admission (`pending` too,
    /// for reads and writes alike); the owner and global-admin arms are not.
    #[test]
    fn review_gates_the_public_and_grant_read_arms() {
        let owner = Uuid::new_v4();
        let owner_ctx = actor_ctx(owner, &[]);
        let admin = actor_ctx(Uuid::new_v4(), &[fuz_auth::ROLE_ADMIN]);
        let stranger = actor_ctx(Uuid::new_v4(), &[]);
        let holder = actor_ctx(Uuid::new_v4(), &[]);
        let mut role_holder = actor_ctx(Uuid::new_v4(), &[]);
        role_holder.role_grants.push(fuz_auth::RoleGrantRow {
            id: Uuid::new_v4(),
            actor_id: role_holder.actor.id,
            role: "member".to_owned(),
            scope_id: None,
        });
        for review_state in MODERATIONS {
            let admitted = admits_audience(review_state);
            let editor_admitted = admits_editor(review_state);
            for visibility in [CellVisibility::Public, CellVisibility::Private] {
                let mut c = cell(visibility, Some(owner));
                c.review_state = review_state.map(str::to_owned);
                let grants = [
                    actor_grant(c.id, holder.actor.id, CellGrantLevel::Viewer),
                    role_grant_row(c.id, "member", None, CellGrantLevel::Editor),
                ];
                let public = visibility == CellVisibility::Public;
                let label = format!("{review_state:?} {visibility:?}");
                assert_eq!(
                    can_view_cell(None, &c, None),
                    public && admitted,
                    "anon {label}"
                );
                assert_eq!(
                    can_view_cell(Some(&stranger), &c, Some(&grants)),
                    public && admitted,
                    "stranger {label}"
                );
                assert!(can_view_cell(Some(&owner_ctx), &c, None), "owner {label}");
                assert!(can_view_cell(Some(&admin), &c, None), "admin {label}");
                assert_eq!(
                    can_view_cell(Some(&holder), &c, Some(&grants)),
                    admitted,
                    "actor grant holder {label}"
                );
                // the role grant is editor-level: it reads and edits a pending cell
                assert_eq!(
                    can_view_cell(Some(&role_holder), &c, Some(&grants)),
                    admitted || editor_admitted,
                    "role editor grant holder {label}"
                );
                assert_eq!(
                    can_edit_cell(Some(&role_holder), &c, Some(&grants)),
                    editor_admitted,
                    "role editor grant holder edits {label}"
                );
                assert!(
                    can_edit_cell(Some(&owner_ctx), &c, None),
                    "owner edits {label}"
                );
            }
        }
    }

    /// The steward arm: the governing root's manager (global admin or the
    /// root's owner) reads a pending or rejected contribution under that root,
    /// and nobody else gains anything from it. Tabled beside `can_view_cell`
    /// over every review state and viewer.
    #[test]
    fn steward_arm_admits_the_root_manager_on_pending_and_rejected_only() {
        let author = Uuid::new_v4();
        let root_owner = Uuid::new_v4();
        let author_ctx = actor_ctx(author, &[]);
        let root_owner_ctx = actor_ctx(root_owner, &[]);
        let admin = actor_ctx(Uuid::new_v4(), &[fuz_auth::ROLE_ADMIN]);
        let stranger = actor_ctx(Uuid::new_v4(), &[]);
        let holder = actor_ctx(Uuid::new_v4(), &[]);
        let root = cell(CellVisibility::Public, Some(root_owner));
        for review_state in MODERATIONS {
            let stewardable = matches!(review_state, Some("pending" | "rejected"));
            let admitted = admits_audience(review_state);
            let mut c = cell(CellVisibility::Private, Some(author));
            c.root_id = Some(root.id);
            c.parent_id = Some(root.id);
            c.review_state = review_state.map(str::to_owned);
            let grants = [actor_grant(c.id, holder.actor.id, CellGrantLevel::Viewer)];
            let label = format!("{review_state:?}");

            assert!(
                !can_steward_cell(None, &c, &root, &RoleRegistry::default()),
                "anon {label}"
            );
            assert!(!can_view_cell(None, &c, None), "anon view {label}");
            assert_eq!(
                can_steward_cell(Some(&root_owner_ctx), &c, &root, &RoleRegistry::default()),
                stewardable,
                "root owner {label}"
            );
            assert!(
                !can_view_cell(Some(&root_owner_ctx), &c, None),
                "the root owner gains no view arm {label}"
            );
            assert_eq!(
                can_steward_cell(Some(&admin), &c, &root, &RoleRegistry::default()),
                stewardable,
                "admin {label}"
            );
            assert!(can_view_cell(Some(&admin), &c, None), "admin views {label}");
            // The author owns the contribution, not the root: they read it
            // through the owner arm, never the steward arm.
            assert!(
                !can_steward_cell(Some(&author_ctx), &c, &root, &RoleRegistry::default()),
                "author {label}"
            );
            assert!(
                can_view_cell(Some(&author_ctx), &c, None),
                "author views {label}"
            );
            assert!(
                !can_steward_cell(Some(&stranger), &c, &root, &RoleRegistry::default()),
                "stranger {label}"
            );
            assert!(
                !can_view_cell(Some(&stranger), &c, None),
                "stranger view {label}"
            );
            assert!(
                !can_steward_cell(Some(&holder), &c, &root, &RoleRegistry::default()),
                "grant holder {label}"
            );
            assert_eq!(
                can_view_cell(Some(&holder), &c, Some(&grants)),
                admitted,
                "grant holder view {label}"
            );
        }
    }

    /// The steward arm needs the cell's own governing root, live.
    #[test]
    fn steward_arm_needs_the_live_governing_root() {
        let root_owner = actor_ctx(Uuid::new_v4(), &[]);
        let root = cell(CellVisibility::Public, Some(root_owner.actor.id));
        let mut c = cell(CellVisibility::Private, Some(Uuid::new_v4()));
        c.root_id = Some(root.id);
        c.review_state = Some("pending".to_owned());
        assert!(
            can_steward_cell(Some(&root_owner), &c, &root, &RoleRegistry::default()),
            "control"
        );

        let mut deleted = root.clone();
        deleted.deleted_at = Some("2026-01-02T00:00:00Z".to_owned());
        assert!(
            !can_steward_cell(Some(&root_owner), &c, &deleted, &RoleRegistry::default()),
            "a tombstoned root"
        );

        let other_root = cell(CellVisibility::Public, Some(root_owner.actor.id));
        assert!(
            !can_steward_cell(Some(&root_owner), &c, &other_root, &RoleRegistry::default()),
            "a root the cell doesn't belong to"
        );

        let mut parentless = c;
        parentless.root_id = None;
        assert!(
            !can_steward_cell(
                Some(&root_owner),
                &parentless,
                &root,
                &RoleRegistry::default()
            ),
            "a root itself"
        );
    }

    const MODERATOR_ROLE: &str = "moderator";

    /// A registry with one moderator role at the cell-backed `space` kind,
    /// and a scoped role with no scope authority.
    fn moderated_roles() -> RoleRegistry {
        let kinds = ScopeKindRegistry::new(vec![ScopeKindSpec::new(
            "space",
            CellScopeExists::new("forum"),
        )])
        .expect("valid kinds");
        RoleRegistry::with_scope_kinds(
            vec![
                RoleSpec::new(MODERATOR_ROLE, vec![GrantPath::Admin])
                    .applicable_scope_kinds(["space"])
                    .scope_authority(ScopeAuthority::Moderator),
                RoleSpec::new("member", vec![GrantPath::Admin]).applicable_scope_kinds(["space"]),
            ],
            kinds,
        )
        .expect("valid registry")
    }

    /// An actor holding one grant of `role` at `scope_id`.
    fn scoped_ctx(actor_id: Uuid, role: &str, scope_id: Option<Uuid>) -> RequestActorContext {
        let mut ctx = actor_ctx(actor_id, &[]);
        ctx.role_grants.push(fuz_auth::RoleGrantRow {
            id: Uuid::new_v4(),
            actor_id,
            role: role.to_owned(),
            scope_id,
        });
        ctx
    }

    /// `root_reviewer`: a manager is the root's owner or a global admin; a
    /// moderator holds a moderator-role grant scoped to the live root, an
    /// ownerless root included; another root's grant, a global grant row, and
    /// a role with no scope authority confer nothing. (Revoked and expired
    /// grants never reach a `RequestActorContext`: its loader reads active
    /// grants only.)
    #[test]
    fn root_reviewer_admits_managers_and_scoped_moderators() {
        let roles = moderated_roles();
        let root_owner = Uuid::new_v4();
        let root = cell(CellVisibility::Public, Some(root_owner));
        let moderator = scoped_ctx(Uuid::new_v4(), MODERATOR_ROLE, Some(root.id));

        assert_eq!(
            root_reviewer(Some(&actor_ctx(root_owner, &[])), &root, &roles),
            Some(RootReviewer::Manager)
        );
        assert_eq!(
            root_reviewer(
                Some(&actor_ctx(Uuid::new_v4(), &[fuz_auth::ROLE_ADMIN])),
                &root,
                &roles
            ),
            Some(RootReviewer::Manager)
        );
        assert_eq!(
            root_reviewer(Some(&moderator), &root, &roles),
            Some(RootReviewer::Moderator)
        );
        assert!(
            !can_manage_cell(Some(&moderator), &root),
            "a moderator never manages"
        );
        assert_eq!(root_reviewer(None, &root, &roles), None, "anon");
        assert_eq!(
            root_reviewer(Some(&moderator), &root, &RoleRegistry::default()),
            None,
            "a registry with no moderator role"
        );

        let mut system_root = root.clone();
        system_root.created_by = None;
        let system_moderator = scoped_ctx(Uuid::new_v4(), MODERATOR_ROLE, Some(system_root.id));
        assert_eq!(
            root_reviewer(Some(&system_moderator), &system_root, &roles),
            Some(RootReviewer::Moderator),
            "an ownerless root is moderatable"
        );

        let mut deleted = root.clone();
        deleted.deleted_at = Some("2026-01-02T00:00:00Z".to_owned());
        assert_eq!(
            root_reviewer(Some(&moderator), &deleted, &roles),
            None,
            "a tombstoned root"
        );

        for (label, ctx) in [
            (
                "another root",
                scoped_ctx(Uuid::new_v4(), MODERATOR_ROLE, Some(Uuid::new_v4())),
            ),
            (
                "a global grant row",
                scoped_ctx(Uuid::new_v4(), MODERATOR_ROLE, None),
            ),
            (
                "a role with no scope authority",
                scoped_ctx(Uuid::new_v4(), "member", Some(root.id)),
            ),
        ] {
            assert_eq!(root_reviewer(Some(&ctx), &root, &roles), None, "{label}");
        }
    }

    /// The steward arm admits a moderator of the root to its pending and
    /// rejected contributions alone, and another root's moderator to none.
    #[test]
    fn steward_arm_admits_a_moderator_on_pending_and_rejected_only() {
        let roles = moderated_roles();
        let root = cell(CellVisibility::Public, Some(Uuid::new_v4()));
        let moderator = scoped_ctx(Uuid::new_v4(), MODERATOR_ROLE, Some(root.id));
        let elsewhere = scoped_ctx(Uuid::new_v4(), MODERATOR_ROLE, Some(Uuid::new_v4()));
        for review_state in MODERATIONS {
            let mut c = cell(CellVisibility::Private, Some(Uuid::new_v4()));
            c.root_id = Some(root.id);
            c.parent_id = Some(root.id);
            c.review_state = review_state.map(str::to_owned);
            assert_eq!(
                can_steward_cell(Some(&moderator), &c, &root, &roles),
                matches!(review_state, Some("pending" | "rejected")),
                "moderator {review_state:?}"
            );
            assert!(
                !can_steward_cell(Some(&elsewhere), &c, &root, &roles),
                "another root's moderator {review_state:?}"
            );
        }
    }

    #[test]
    fn role_editor_grant_admits_edit_but_viewer_role_grant_does_not() {
        // The orthogonal axis the existing role test misses: a role-SHAPED grant
        // at the EDIT tier. Every other `can_edit_cell` test uses actor-shaped
        // grants. Role grants are broad-blast-radius — one row admits every
        // holder of the role — so an over-admit here (a viewer-level role grant
        // wrongly admitting edit, or a scope-mismatch admitting edit) is a
        // privilege-escalation bug.
        let scope = Uuid::new_v4();
        let mut teacher = actor_ctx(Uuid::new_v4(), &[]);
        teacher.role_grants.push(fuz_auth::RoleGrantRow {
            id: Uuid::new_v4(),
            actor_id: teacher.actor.id,
            role: "teacher".to_owned(),
            scope_id: Some(scope),
        });
        let c = cell(CellVisibility::Private, Some(Uuid::new_v4()));

        // A scope-matched EDITOR-level role grant admits edit.
        let editor_grant = [role_grant_row(
            c.id,
            "teacher",
            Some(scope),
            CellGrantLevel::Editor,
        )];
        assert!(can_edit_cell(Some(&teacher), &c, Some(&editor_grant)));

        // A VIEWER-level role grant must NOT admit edit (the editor-tier filter).
        let viewer_grant = [role_grant_row(
            c.id,
            "teacher",
            Some(scope),
            CellGrantLevel::Viewer,
        )];
        assert!(!can_edit_cell(Some(&teacher), &c, Some(&viewer_grant)));

        // A different scope must NOT admit edit even at the editor tier.
        let wrong_scope = [role_grant_row(
            c.id,
            "teacher",
            Some(Uuid::new_v4()),
            CellGrantLevel::Editor,
        )];
        assert!(!can_edit_cell(Some(&teacher), &c, Some(&wrong_scope)));
    }

    /// One stated role-scope case: the caller holds `member` at `held`
    /// (`None` is global); the private cell another actor owns carries one
    /// role-shaped grant; `view` and `edit` are what the statement gives.
    struct ScopeCase {
        name: &'static str,
        held: Option<Uuid>,
        level: CellGrantLevel,
        role: &'static str,
        scope: Option<Uuid>,
        review_state: Option<&'static str>,
        view: bool,
        edit: bool,
    }

    /// Role-scope matching as the statement gives it ("Who reaches a cell"):
    /// a grant naming a role admits a holder of the role at the scope it
    /// names, or at any scope when it names none; a global holder holds the
    /// role at no scope, so it doesn't match a grant naming one; a `viewer` grant gives view
    /// while unreviewed or admitted, an `editor` grant view while not
    /// rejected and edit on an owned cell. Each case's answer is written out,
    /// not derived. Mirrors the TS `src/test/cell_role_scope_cases.ts`.
    #[test]
    fn role_scope_matching_as_stated() {
        use CellGrantLevel::{Editor, Viewer};
        let s = Some(Uuid::new_v4());
        let t = Some(Uuid::new_v4());
        let case = |name, held, level, role, scope, review_state, view, edit| ScopeCase {
            name,
            held,
            level,
            role,
            scope,
            review_state,
            view,
            edit,
        };
        let cases = [
            case(
                "held S, viewer at S",
                s,
                Viewer,
                "member",
                s,
                None,
                true,
                false,
            ),
            case(
                "held S, editor at S",
                s,
                Editor,
                "member",
                s,
                None,
                true,
                true,
            ),
            case(
                "held S, viewer at T",
                s,
                Viewer,
                "member",
                t,
                None,
                false,
                false,
            ),
            case(
                "held S, editor at T",
                s,
                Editor,
                "member",
                t,
                None,
                false,
                false,
            ),
            case(
                "held S, viewer at any",
                s,
                Viewer,
                "member",
                None,
                None,
                true,
                false,
            ),
            case(
                "held S, editor at any",
                s,
                Editor,
                "member",
                None,
                None,
                true,
                true,
            ),
            case(
                "held global, viewer at S",
                None,
                Viewer,
                "member",
                s,
                None,
                false,
                false,
            ),
            case(
                "held global, editor at S",
                None,
                Editor,
                "member",
                s,
                None,
                false,
                false,
            ),
            case(
                "held global, viewer at any",
                None,
                Viewer,
                "member",
                None,
                None,
                true,
                false,
            ),
            case(
                "held global, editor at any",
                None,
                Editor,
                "member",
                None,
                None,
                true,
                true,
            ),
            case(
                "held S, other role viewer at S",
                s,
                Viewer,
                "other",
                s,
                None,
                false,
                false,
            ),
            case(
                "held S, other role editor at S",
                s,
                Editor,
                "other",
                s,
                None,
                false,
                false,
            ),
            case(
                "held global, other role editor at any",
                None,
                Editor,
                "other",
                None,
                None,
                false,
                false,
            ),
            case(
                "held S, other role viewer at any",
                s,
                Viewer,
                "other",
                None,
                None,
                false,
                false,
            ),
            case(
                "admitted, held S, viewer at S",
                s,
                Viewer,
                "member",
                s,
                Some("admitted"),
                true,
                false,
            ),
            case(
                "rejected, held S, editor at S",
                s,
                Editor,
                "member",
                s,
                Some("rejected"),
                false,
                false,
            ),
            case(
                "pending, held S, viewer at S",
                s,
                Viewer,
                "member",
                s,
                Some("pending"),
                false,
                false,
            ),
            case(
                "pending, held S, editor at S",
                s,
                Editor,
                "member",
                s,
                Some("pending"),
                true,
                true,
            ),
            case(
                "pending, held S, editor at T",
                s,
                Editor,
                "member",
                t,
                Some("pending"),
                false,
                false,
            ),
            case(
                "pending, held global, editor at any",
                None,
                Editor,
                "member",
                None,
                Some("pending"),
                true,
                true,
            ),
        ];
        for c in cases {
            let caller = scoped_ctx(Uuid::new_v4(), "member", c.held);
            let mut cell = cell(CellVisibility::Private, Some(Uuid::new_v4()));
            cell.review_state = c.review_state.map(str::to_owned);
            let grants = [role_grant_row(cell.id, c.role, c.scope, c.level)];
            assert_eq!(
                can_view_cell(Some(&caller), &cell, Some(&grants)),
                c.view,
                "{}: view",
                c.name
            );
            assert_eq!(
                can_edit_cell(Some(&caller), &cell, Some(&grants)),
                c.edit,
                "{}: edit",
                c.name
            );
            assert!(!can_manage_cell(Some(&caller), &cell), "{}: manage", c.name);
            // without the held grant the cell is closed: the grant decided it
            let bare = actor_ctx(caller.actor.id, &[]);
            assert!(
                !can_view_cell(Some(&bare), &cell, Some(&grants)),
                "{}: bare",
                c.name
            );
        }
    }

    /// A scoped `admin` row at a root is no reviewer of it: a root's manager
    /// is a global admin or its owner, and `admin` has no scope authority.
    #[test]
    fn a_scoped_admin_at_a_root_reviews_nothing() {
        let roles = moderated_roles();
        let root = cell(CellVisibility::Public, Some(Uuid::new_v4()));
        let scoped_admin = scoped_ctx(Uuid::new_v4(), fuz_auth::ROLE_ADMIN, Some(root.id));
        assert_eq!(root_reviewer(Some(&scoped_admin), &root, &roles), None);
        let moderator = scoped_ctx(Uuid::new_v4(), MODERATOR_ROLE, Some(root.id));
        for review_state in ["pending", "rejected"] {
            let mut c = cell(CellVisibility::Private, Some(Uuid::new_v4()));
            c.root_id = Some(root.id);
            c.parent_id = Some(root.id);
            c.review_state = Some(review_state.to_owned());
            assert!(
                !can_steward_cell(Some(&scoped_admin), &c, &root, &roles),
                "{review_state}"
            );
            // the control: a moderator at the root stewards it
            assert!(
                can_steward_cell(Some(&moderator), &c, &root, &roles),
                "{review_state}: control"
            );
        }
        // the control: a global admin manages the root
        let admin = scoped_ctx(Uuid::new_v4(), fuz_auth::ROLE_ADMIN, None);
        assert_eq!(
            root_reviewer(Some(&admin), &root, &roles),
            Some(RootReviewer::Manager)
        );
    }
}
