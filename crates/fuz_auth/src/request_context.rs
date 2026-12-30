//! Request contexts and the dispatcher's authorization phase.
//!
//! **Two structs, three resolved states.** Account-grain operations (logout,
//! password change) carry a [`RequestContext`] (account only); actions that
//! resolve an actor carry a [`RequestActorContext`] (account + actor +
//! `role_grants`). The dispatcher's authorization phase ([`apply_authorization_phase`])
//! produces one of three [`ResolvedAuthOwned`] states — anonymous, account-grain,
//! or actor-bound — reusing the two structs as payloads so the type-level actor
//! guarantee survives (make-impossible-states).
//!
//! The actor binds **here, at the authorization phase**, not at credential
//! resolution: the transport resolves account-grain identity and the dispatcher
//! resolves the acting actor from the request's `acting` input. This mirrors
//! `fuz_app`'s `auth/request_context.ts` (`resolve_acting_actor` +
//! `apply_authorization_phase`).

use deadpool_postgres::GenericClient;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::account_schema::AccountRow;
use crate::action_auth::{AuthAxis, AuthSpec};
use crate::actor_queries::{
    ResolveActingActorResult, query_role_grant_find_active_for_actor, query_role_grant_lock_active,
    resolve_acting_actor,
};
use crate::actor_schema::ActorRow;
use crate::audit_emitter::AuditLogInput;
use crate::audit_event_type::AuditEventType;
use crate::role_grant_schema::RoleGrantRow;
use fuz_http::{JsonrpcError, JsonrpcErrorCode, internal_error_with_source};

/// Account-only context (`actor: None`).
///
/// Built by the authorization phase for account-grain actions — operations on
/// the caller's own account (logout, password change, account self-service)
/// that don't need a persona.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub account: AccountRow,
}

/// Actor-bound context. Built by the authorization phase when the action
/// resolves an actor (`actor: Optional` / `Required`) — most RPC handlers,
/// where the actor is the bridge to role grants.
#[derive(Debug, Clone)]
pub struct RequestActorContext {
    pub account: AccountRow,
    pub actor: ActorRow,
    pub role_grants: Vec<RoleGrantRow>,
}

impl RequestActorContext {
    /// Check if this context has an active role grant for `role` at exactly
    /// `scope` — `None` matches a **global** (unscoped) grant only.
    ///
    /// Mirrors TS `has_scoped_role`. `has_scoped_role(ROLE_ADMIN, None)` is
    /// the admin check everywhere admin confers authority: a scoped `admin`
    /// row (which no grant path mints — builtin roles are global-only)
    /// confers nothing.
    #[must_use]
    pub fn has_scoped_role(&self, role: &str, scope: Option<Uuid>) -> bool {
        self.role_grants
            .iter()
            .any(|g| g.role == role && g.scope_id == scope)
    }

    /// Check if this context has an active role grant for any of `roles` at
    /// exactly `scope` (`None` = global). Empty `roles` admits no-one. Takes
    /// any string slice, so a registry's owned role names need no copy.
    ///
    /// Mirrors TS `has_any_scoped_role`. The dispatcher's role gate calls it
    /// with `None`: a spec's `roles` names no scope, so only a global grant
    /// satisfies it.
    #[must_use]
    pub fn has_any_scoped_role<S: AsRef<str>>(&self, roles: &[S], scope: Option<Uuid>) -> bool {
        self.role_grants
            .iter()
            .any(|g| g.scope_id == scope && roles.iter().any(|r| r.as_ref() == g.role))
    }
}

/// Owned resolved-auth state, living on the dispatcher's frame for the
/// duration of a request. Handlers borrow a [`ResolvedAuthContext`] view of it.
///
/// Three states — exactly the cases the authorization phase produces:
///
/// - [`Anonymous`](Self::Anonymous) — public actions, or an unauthenticated
///   caller on an `Optional` axis.
/// - [`Account`](Self::Account) — account-grain (`actor: None`): the resolved
///   account with no persona.
/// - [`Actor`](Self::Actor) — an acting actor resolved from `acting` (or the
///   single-actor account), with `role_grants` loaded.
#[derive(Debug)]
pub enum ResolvedAuthOwned {
    /// No identity surfaced.
    Anonymous,
    /// Account-grain (no actor).
    Account(RequestContext),
    /// Actor-bound.
    Actor(RequestActorContext),
}

impl ResolvedAuthOwned {
    /// Borrow this owned state as the handler-facing [`ResolvedAuthContext`].
    #[must_use]
    pub const fn as_context(&self) -> ResolvedAuthContext<'_> {
        match self {
            Self::Anonymous => ResolvedAuthContext::Anonymous,
            Self::Account(c) => ResolvedAuthContext::Account(c),
            Self::Actor(c) => ResolvedAuthContext::Actor(c),
        }
    }
}

/// Handler-facing borrowed view of the resolved auth state.
///
/// A discriminated enum reusing the existing two structs as payloads (the
/// idiomatic Rust analog of TS's nullable-actor struct + narrowing). `actor:
/// Required` handlers match [`Actor`](Self::Actor) and get the guaranteed actor
/// with no `Option` unwrap; identity-aware reads call [`Self::actor`] for the
/// `Option<&RequestActorContext>` shape.
#[derive(Debug, Clone, Copy)]
pub enum ResolvedAuthContext<'a> {
    /// No identity (public / unauthenticated optional axis).
    Anonymous,
    /// Account-grain (`actor: None`) — account self-service.
    Account(&'a RequestContext),
    /// Actor resolved — actor guaranteed at the type level.
    Actor(&'a RequestActorContext),
}

impl<'a> ResolvedAuthContext<'a> {
    /// The resolved actor context, or `None` for the anonymous / account-grain
    /// states. Identity-aware reads (`cell_get` / `cell_find`) call this to get
    /// the `Option<&RequestActorContext>` their authz predicates take.
    #[must_use]
    pub const fn actor(self) -> Option<&'a RequestActorContext> {
        match self {
            Self::Actor(c) => Some(c),
            Self::Anonymous | Self::Account(_) => None,
        }
    }

    /// The resolved actor context, for a handler whose spec requires one.
    ///
    /// The dispatcher's `actor: Required` gate resolves the actor before such a
    /// handler runs, so a missing one is a wiring bug: it answers
    /// `internal_error`, not the caller's `unauthenticated`. A handler that
    /// admits anonymous or account-grain callers reads [`Self::actor`] instead.
    ///
    /// # Errors
    ///
    /// `internal_error` when no actor is resolved, logged at `error`.
    pub fn require_actor(self) -> Result<&'a RequestActorContext, JsonrpcError> {
        self.actor().ok_or_else(|| {
            fuz_http::internal_error_with_logged_context(
                "unreachable: an actor-bound action ran without an acting actor",
            )
        })
    }

    /// The resolved account, or `None` for the anonymous state.
    #[must_use]
    pub const fn account(self) -> Option<&'a AccountRow> {
        match self {
            Self::Anonymous => None,
            Self::Account(c) => Some(&c.account),
            Self::Actor(c) => Some(&c.account),
        }
    }

    /// The account-grain context, or `None` unless this is the `Account` state.
    ///
    /// The account-grain dispatch bridge (`fuz_actions::auth_adapter`) calls
    /// this for `actor: None` specs — the authorization phase produces the
    /// `Account` variant for them (no actor resolved), and the handler needs the
    /// whole `&RequestContext`. Unlike [`Self::account`], this is `None` for the
    /// `Actor` variant: the account-grain families are declared `actor: None`,
    /// so they never resolve an actor, and a defensive `None` here surfaces a
    /// wiring mistake rather than silently account-grain-ing an actor context.
    #[must_use]
    pub const fn account_grain(self) -> Option<&'a RequestContext> {
        match self {
            Self::Account(c) => Some(c),
            Self::Anonymous | Self::Actor(_) => None,
        }
    }
}

/// Reconfirm a request's role snapshot just before its transaction commits.
///
/// Locks every grant in the actor context's `role_grants` `FOR SHARE`
/// ([`query_role_grant_lock_active`]) and refuses unless all still stand.
///
/// The snapshot is read on a pooled client before the transaction opens, so a
/// revoke that commits while the handler runs would otherwise let writes
/// authorized on the revoked grant commit after it. Locked here, a revoke in
/// flight is waited out and then seen; a revoke that starts later waits for
/// this commit. Every grant of the snapshot is locked, not only the one a check
/// read, so an unrelated revoke in flight refuses too — rare, and it fails
/// closed. A grant the acting actor revoked in this transaction stands
/// (`revoked_by` it, `revoked_at = NOW()`) — the request's own revoke (an admin
/// revoking their own grant, a self-service disable) is its act, not a race.
/// Two such requests revoking each other's grants can meet here in opposite
/// orders; Postgres ends one (`40P01`), answered 503. Taken last, after every lock the handler took, as grants are last in
/// the lock class order: taken at the transaction's start it would deadlock
/// a revoke, which locks its revokee's account before the grant.
///
/// An anonymous or account-grain context, or an actor holding no grants,
/// reads nothing. Called by `fuz_actions`'s dispatcher between a handler's
/// `Ok` and its commit. Twin of the TS `confirm_role_grants_active`.
///
/// # Errors
///
/// [`RoleSnapshotError::Revoked`] when a grant no longer stands — the caller
/// rolls its transaction back — or [`RoleSnapshotError::Db`], the read's
/// failure.
pub async fn confirm_role_grants_active(
    client: &(impl GenericClient + ?Sized),
    auth: ResolvedAuthContext<'_>,
) -> Result<(), RoleSnapshotError> {
    match auth.actor() {
        Some(ctx) => confirm_actor_role_grants_active(client, ctx).await,
        None => Ok(()),
    }
}

/// [`confirm_role_grants_active`] over an actor context.
///
/// What a REST route's reconfirm runs: a consumer's own transactional route
/// (an axum handler holding a [`RequestActorContext`]) calls
/// [`crate::route_helpers::reconfirm_route_role_snapshot`] last before its
/// commit, which runs this and on [`RoleSnapshotError::Revoked`] writes the
/// refusal's `role_snapshot_refused` row and answers the 403, as the
/// dispatcher does for an action.
///
/// # Errors
///
/// As [`confirm_role_grants_active`].
pub async fn confirm_actor_role_grants_active(
    client: &(impl GenericClient + ?Sized),
    ctx: &RequestActorContext,
) -> Result<(), RoleSnapshotError> {
    if ctx.role_grants.is_empty() {
        return Ok(());
    }
    let mut ids: Vec<Uuid> = ctx.role_grants.iter().map(|g| g.id).collect();
    ids.sort_unstable();
    ids.dedup();
    let standing = query_role_grant_lock_active(client, &ids, &ctx.actor.id)
        .await
        .map_err(RoleSnapshotError::Db)?;
    let revoked_grant_ids: Vec<Uuid> = ids
        .into_iter()
        .filter(|id| !standing.contains(id))
        .collect();
    if revoked_grant_ids.is_empty() {
        Ok(())
    } else {
        Err(RoleSnapshotError::Revoked { revoked_grant_ids })
    }
}

/// The `role_snapshot_refused` audit row a refusal of the role snapshot
/// reconfirm leaves.
///
/// Written on the pool (`outcome: failure`): the acting
/// actor and its account, the client IP, and
/// `{surface, name, revoked_grant_ids}` — `surface` `"action"` with the
/// method, or `"route"` with `<METHOD> <path pattern>`. Twin of the TS
/// `create_role_snapshot_refusal_recorder`.
#[must_use]
pub fn role_snapshot_refused_input(
    actor_id: Uuid,
    account_id: Uuid,
    (surface, name): (&str, &str),
    revoked_grant_ids: &[Uuid],
    ip: Option<String>,
) -> AuditLogInput {
    AuditLogInput::for_event(AuditEventType::RoleSnapshotRefused)
        .failure()
        .actor(actor_id)
        .account(account_id)
        .ip(ip)
        .metadata(serde_json::json!({
            "surface": surface,
            "name": name,
            "revoked_grant_ids": revoked_grant_ids.iter().map(Uuid::to_string).collect::<Vec<_>>(),
        }))
}

/// Refuse a request whose authority went away before its commit.
///
/// Writes the `role_snapshot_refused` row on the pool
/// ([`role_snapshot_refused_input`]) and answers 403 `role_revoked`
/// ([`RoleSnapshotError::into_jsonrpc`]), for the action dispatcher's
/// pre-commit reconfirm and a handler's own re-read. A REST route's twin,
/// answering a `Response`, is
/// [`crate::route_helpers::reconfirm_route_role_snapshot`].
/// `revoked_grant_ids` is empty when the authority held no grant that ended:
/// it went with the caller's account or actor. Twin of the TS `role_revoked_refusal`, whose dispatcher writes the
/// row — so a TS handler that swallows the refusal records none, where this
/// one has already written it.
#[must_use]
pub fn refuse_role_snapshot(
    audit: &std::sync::Arc<crate::audit_emitter::AuditEmitter>,
    ctx: &RequestActorContext,
    site: (&str, &str),
    revoked_grant_ids: Vec<Uuid>,
    ip: Option<String>,
) -> JsonrpcError {
    // the one row the refusal leaves, on the pool: its success rows roll back
    // with its writes
    drop(audit.emit(role_snapshot_refused_input(
        ctx.actor.id,
        ctx.account.id,
        site,
        &revoked_grant_ids,
        ip,
    )));
    RoleSnapshotError::Revoked { revoked_grant_ids }.into_jsonrpc()
}

/// Why [`confirm_role_grants_active`] refused.
#[derive(Debug, thiserror::Error)]
pub enum RoleSnapshotError {
    /// A grant of the snapshot no longer stands: 403 `role_revoked`.
    #[error("a grant the request was authorized on was revoked or expired")]
    Revoked {
        /// The snapshot's grants found no longer standing, in id order — what
        /// the `role_snapshot_refused` row names
        /// ([`role_snapshot_refused_input`]).
        revoked_grant_ids: Vec<Uuid>,
    },
    /// The locking read failed — an unavailable database (503), or a
    /// statement on an aborted transaction (`25P02`, a handler that swallowed
    /// a failed statement).
    #[error("role snapshot reconfirm failed")]
    Db(#[source] tokio_postgres::Error),
}

impl RoleSnapshotError {
    /// The wire error: `forbidden` with `message` and `data.reason`
    /// [`fuz_http::ERROR_ROLE_REVOKED`] — the message is the reason, so the
    /// REST body the TS twin flattens from it reads `{"error": "role_revoked"}`
    /// with no `message` — or the read's failure (`service_unavailable` for an
    /// unavailable database, else `internal_error`).
    #[must_use]
    pub fn into_jsonrpc(self) -> JsonrpcError {
        match self {
            Self::Revoked { .. } => fuz_http::forbidden(
                fuz_http::ERROR_ROLE_REVOKED,
                Some(fuz_http::ERROR_ROLE_REVOKED),
            ),
            Self::Db(e) => internal_error_with_source("role snapshot reconfirm", &e),
        }
    }
}

/// What the authorization phase settles without a database: see
/// [`authorization_phase_no_db`].
#[derive(Debug)]
pub enum NoDbAuthorization<'a> {
    /// The phase is done; no query would run.
    Resolved(ResolvedAuthOwned),
    /// The spec has an actor axis and the request an account, whose acting
    /// actor [`apply_authorization_phase`] reads.
    NeedsActor(&'a AccountRow),
}

/// The half of [`apply_authorization_phase`] that reads nothing.
///
/// A dispatcher runs it before checking out a client: a public spec and a
/// missing credential are anonymous, and a spec with no actor axis is
/// account-grain.
#[must_use]
pub fn authorization_phase_no_db<'a>(
    account: Option<&'a AccountRow>,
    auth: &AuthSpec,
) -> NoDbAuthorization<'a> {
    if auth.is_public() {
        return NoDbAuthorization::Resolved(ResolvedAuthOwned::Anonymous);
    }
    let Some(account) = account else {
        // Optional axis hit without a credential. `Required` callers were
        // already rejected at the pre-authorization 401 gate.
        return NoDbAuthorization::Resolved(ResolvedAuthOwned::Anonymous);
    };
    if !auth.needs_actor() {
        // Account-grain (`actor: None`) — no persona resolution.
        return NoDbAuthorization::Resolved(ResolvedAuthOwned::Account(RequestContext {
            account: account.clone(),
        }));
    }
    NoDbAuthorization::NeedsActor(account)
}

/// The dispatcher's authorization phase — resolve the acting actor and build
/// the [`ResolvedAuthOwned`] context.
///
/// Ports `fuz_app`'s `apply_authorization_phase`. Branching by
/// `auth.account` × `auth.actor`:
///
/// - public (`account: None, actor: None`) → [`ResolvedAuthOwned::Anonymous`].
/// - `account == None` (optional axis, no credential) → `Anonymous`. `Required`
///   callers were already rejected by the pre-authorization 401.
/// - `actor == None` (account-grain) → [`ResolvedAuthOwned::Account`].
/// - `actor == Required | Optional` → resolve via [`resolve_acting_actor`]:
///   - resolved → [`ResolvedAuthOwned::Actor`] with `role_grants` loaded.
///   - multi-actor + no `acting` → `actor_required` 400 (`Required`) or
///     account-grain fallback (`Optional`).
///   - `acting` names a foreign actor → `actor_not_on_account` 400.
///   - zero actors → `no_actors_on_account` 500 on a live account (signup
///     invariant violation, logged at `error` with its `account_id`), the 401
///     `unauthenticated` on a removed one.
///
/// The credential-resolved `account` is reused for the built context, and the
/// acting actor is the row [`resolve_acting_actor`] read — neither is read a
/// second time, so there is no torn read between two reads, as in the twin.
/// An account removed after the credential read reaches the phase anyway: an
/// account-grain spec builds on the carried row, and an actor-grain one finds
/// the account's actors gone and answers the dead credential's 401, as a
/// request arriving after the removal does.
///
/// # Errors
///
/// Returns a [`JsonrpcError`] folding the resolution failure into the wire
/// shape (`actor_required` / `actor_not_on_account` 400, `unauthenticated` 401
/// for an account removed since its credential was read, `no_actors_on_account`
/// 500), or an internal error on a DB failure.
pub async fn apply_authorization_phase<C: GenericClient + ?Sized>(
    client: &C,
    account: Option<&AccountRow>,
    auth: &AuthSpec,
    acting: Option<Uuid>,
) -> Result<ResolvedAuthOwned, JsonrpcError> {
    let account = match authorization_phase_no_db(account, auth) {
        NoDbAuthorization::Resolved(resolved) => return Ok(resolved),
        NoDbAuthorization::NeedsActor(account) => account,
    };

    // `actor: Required` or `actor: Optional` — resolve the acting actor.
    let resolved = resolve_acting_actor(client, &account.id, acting)
        .await
        .map_err(|e| {
            internal_error_with_source("authorization phase: actor resolution failed", &e)
        })?;

    match resolved {
        ResolveActingActorResult::Resolved(actor) => {
            let role_grants = query_role_grant_find_active_for_actor(client, &actor.id)
                .await
                .map_err(|e| {
                    internal_error_with_source("authorization phase: role grants query failed", &e)
                })?;
            Ok(ResolvedAuthOwned::Actor(RequestActorContext {
                account: account.clone(),
                actor,
                role_grants,
            }))
        }
        ResolveActingActorResult::ActorRequired { available } => {
            if matches!(auth.actor, AuthAxis::Optional) {
                // Multi-actor account, no pick — fall back to account-grain.
                Ok(ResolvedAuthOwned::Account(RequestContext {
                    account: account.clone(),
                }))
            } else {
                Err(actor_required_error(&available))
            }
        }
        ResolveActingActorResult::ActorNotOnAccount => Err(actor_not_on_account_error()),
        ResolveActingActorResult::NoActors => {
            // `require_acting_actor` logs the same for the REST routes and the WS upgrade
            tracing::error!(account_id = %account.id, "account has no active actors");
            Err(no_actors_error())
        }
        // removed since the credential was read: the dead credential's 401
        ResolveActingActorResult::AccountRemoved => Err(fuz_http::unauthenticated()),
    }
}

/// `actor_required` 400 — multi-actor account, no `acting` pick. Carries the
/// available actor list so the client can prompt; never a silent pick.
fn actor_required_error(available: &[ActorRow]) -> JsonrpcError {
    let available_json: Vec<Value> = available
        .iter()
        .map(|a| json!({"id": a.id, "name": a.name}))
        .collect();
    JsonrpcError {
        code: JsonrpcErrorCode::InvalidParams,
        message: "actor_required".to_owned(),
        data: Some(json!({"reason": "actor_required", "available": available_json})),
    }
}

/// `actor_not_on_account` 400 — `acting` named an actor not on the account.
/// Opaque (no available list echoed).
fn actor_not_on_account_error() -> JsonrpcError {
    JsonrpcError {
        code: JsonrpcErrorCode::InvalidParams,
        message: "actor_not_on_account".to_owned(),
        data: Some(json!({"reason": "actor_not_on_account"})),
    }
}

/// `no_actors_on_account` 500 — a live account enumerated zero actors. A
/// server-invariant violation: signup / bootstrap always mint an actor in-tx.
fn no_actors_error() -> JsonrpcError {
    JsonrpcError {
        code: JsonrpcErrorCode::InternalError,
        message: "no_actors_on_account".to_owned(),
        data: Some(json!({"reason": "no_actors_on_account"})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wiring bug is named in the log and not to the client.
    #[test]
    fn require_actor_without_an_actor_logs_its_label_and_answers_the_fixed_message() {
        let log = fuz_testing::LogCapture::start();
        let error = ResolvedAuthContext::Anonymous
            .require_actor()
            .expect_err("no actor is resolved");
        assert_eq!(error.code, JsonrpcErrorCode::InternalError);
        assert_eq!(error.message, fuz_http::INTERNAL_ERROR_MESSAGE);
        assert_eq!(error.data, None);
        let events = log.events();
        assert_eq!(events.len(), 1, "{events:#?}");
        assert_eq!(events[0].level, tracing::Level::ERROR);
        assert_eq!(
            events[0].field("context"),
            Some("unreachable: an actor-bound action ran without an acting actor"),
            "{events:#?}"
        );
    }
}
