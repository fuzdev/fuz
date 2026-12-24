//! Role-grant row shape.

/// Row from the `role_grant` table (active role grants only).
#[derive(Debug, Clone)]
pub struct RoleGrantRow {
    pub id: uuid::Uuid,
    pub actor_id: uuid::Uuid,
    pub role: String,
    /// Scope this grant applies to, or `None` for a global grant, which a
    /// check at a scope doesn't match
    /// ([`has_scoped_role`](crate::RequestActorContext::has_scoped_role)): a
    /// rule that admits a global `admin` everywhere asks for that grant too.
    /// Consumed by resource-side ACL checks (e.g. `fuz_cell`'s role-shaped
    /// `cell_grant` admit, which matches `(role, scope_id?)`).
    /// `scope_kind` is deliberately not carried: cell grants discriminate
    /// on `scope_id` alone (UUID collisions across kinds are infeasible).
    pub scope_id: Option<uuid::Uuid>,
}

/// The SQL predicate for an **active** role grant aliased `alias`: not
/// revoked and not expired.
///
/// The grant row's own liveness only. Whether its holder is live — the actor
/// and its account not soft-deleted, which doesn't revoke grants — is
/// [`role_grant_live_sql`], for the reads that need it (a member list, an
/// admission gate); a read off an already-resolved actor doesn't.
///
/// # Examples
///
/// ```
/// assert_eq!(
///     fuz_auth::role_grant_active_sql("rg"),
///     "rg.revoked_at IS NULL AND (rg.expires_at IS NULL OR rg.expires_at > NOW())",
/// );
/// ```
#[must_use]
pub fn role_grant_active_sql(alias: &str) -> String {
    format!(
        "{alias}.revoked_at IS NULL AND ({alias}.expires_at IS NULL OR {alias}.expires_at > NOW())"
    )
}

/// The SQL predicate for a **live** role grant: active
/// ([`role_grant_active_sql`]) and held by a live actor of a live account,
/// neither soft-deleted.
///
/// A soft delete keeps the grants of the actor or account it tombstones (an
/// undelete restores them), so a read that lists or admits holders of a role
/// needs this predicate: a member, an owner, a keeper, or an admin is a live
/// grant. The caller joins `grant`'s actor as `actor` and that actor's account
/// as `account`, in whichever direction its read runs, and adds this to the
/// `WHERE`.
///
/// # Examples
///
/// ```
/// assert_eq!(
///     fuz_auth::role_grant_live_sql("rg", "act", "a"),
///     "rg.revoked_at IS NULL AND (rg.expires_at IS NULL OR rg.expires_at > NOW()) \
///      AND act.deleted_at IS NULL AND a.deleted_at IS NULL",
/// );
/// ```
#[must_use]
pub fn role_grant_live_sql(grant: &str, actor: &str, account: &str) -> String {
    format!(
        "{active} AND {actor}.deleted_at IS NULL AND {account}.deleted_at IS NULL",
        active = role_grant_active_sql(grant),
    )
}
