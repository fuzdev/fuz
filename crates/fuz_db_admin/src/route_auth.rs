//! Internal session/bearer auth gating for the db-admin router.
//!
//! Parameterized by the required global role + session cookie name so each
//! consumer supplies its own (e.g. `admin`, or a deployment's own role). Runs
//! the spine pipeline ([`fuz_auth::AuthGate::resolve_credential`]: daemon-token
//! → cookie → bearer) plus a role gate; the origin check is each handler's
//! first step. Error bodies match the spine's flat REST
//! envelope (`{ "error": <code> }`) so the cross-backend round-trip +
//! data-exposure suites see one wire shape on every backend.

use axum::response::{IntoResponse, Response};
use fuz_auth::actor_queries::query_role_grant_find_active_for_actor;
use fuz_auth::route_helpers::require_acting_actor;
use fuz_auth::{
    OriginChecked, RequestActorContext, TokenSurface, credential_type_required_response,
    token_scope_surface_denied_response,
};
use fuz_http::{
    authentication_required_response, db_unavailable_response_with_source,
    insufficient_permissions_response, internal_error_response_with_source,
};
use uuid::Uuid;

/// Why [`require_role`] or a read behind it refused, holding the response to
/// answer with. A read marks every answer but [`Self::CredentialRead`]
/// `no-store` ([`crate::no_store_answer`]).
pub enum Refusal {
    /// The credential walk's read failed. The TS twin answers this from its
    /// auth middleware, ahead of the route and of the headers it declares.
    CredentialRead(Response),
    /// The route refused: a gate, its input, or its own read.
    Route(Response),
}

impl From<Response> for Refusal {
    fn from(response: Response) -> Self {
        Self::Route(response)
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::CredentialRead(response) | Self::Route(response) => response,
        }
    }
}

/// Resolve the request's auth and its acting actor, and require
/// `required_role` as a global grant **of that actor** — the TS db routes'
/// `auth: {account: 'required', actor: 'required', roles: [<role>]}`.
/// Admission returns the actor context: the row `DELETE`'s audit attribution
/// (its account) and its role snapshot, which the delete reconfirms under lock
/// last before its commit ([`fuz_auth::confirm_actor_role_grants_active`]).
///
/// Returns 401 when no credential resolves, then refuses coarse-to-fine in
/// the TS pipeline's phase order: the credential-channel gate
/// (`credential_type_required` 403), the token-scope surface gate
/// (`token_scope_required` 403), the acting-selector resolution
/// (`actor_not_on_account` / `actor_required` 400, the removed account's 401,
/// `no_actors_on_account` 500 — the authorization phase), and finally the
/// role gate (`insufficient_permissions` 403).
///
/// ## Actor grain
///
/// The caller's parsed `?acting=` selector resolves with the spine's
/// `resolve_acting_actor` semantics ([`require_acting_actor`]): a foreign
/// actor 400s, and a multi-actor account must pick (`actor_required` with the
/// available list). The role 403 then runs over the resolved actor's active
/// grants (`query_role_grant_find_active_for_actor`, the load the spine's
/// `apply_authorization_phase` makes), so on a multi-actor account a persona
/// without the role is refused even when a sibling actor holds it. Tombstones
/// are excluded on both sides: resolution skips a soft-deleted actor and
/// answers a removed account's 401, so a grant surviving on either is never
/// read.
///
/// The snapshot is every active grant the actor holds, of every role — not
/// only the gate's — so the delete's reconfirm refuses on a revoke of any of
/// them, as the TS route runner's does.
///
/// # Errors
///
/// Returns the [`Refusal`] when auth is absent, the acting selector fails to
/// resolve, or the acting actor holds no global `required_role` grant; a
/// logged 500 on a DB failure (503 when the database is unavailable), as
/// [`Refusal::CredentialRead`] when it is the credential walk's.
pub async fn require_role(
    state: &crate::DbAdminRouteState,
    origin: OriginChecked<'_>,
    client_ip: &str,
    acting: Option<Uuid>,
) -> Result<RequestActorContext, Refusal> {
    // the bearer leg records `client_ip` as `api_token.last_used_ip`
    let auth = match state.gate.resolve_credential(origin, client_ip).await {
        Ok(Some(auth)) => auth,
        Ok(None) => return Err(authentication_required_response().into()),
        Err(fault) => return Err(Refusal::CredentialRead(fault.into_response())),
    };

    // Credential-channel gate — the axis the spine's `AuthSpec`s declare,
    // expressible on this REST surface too (the TS twin declares
    // `credential_types` on every db route spec). Checked before the scope
    // and role gates: a wrong channel learns nothing about the deployment's
    // token scoping or role structure.
    if !state.credential_gate.admits(Some(auth.credential_type())) {
        return Err(credential_type_required_response(state.credential_gate).into());
    }

    // Token-scope surface gate — **the reason rule 3 exists**.
    //
    // This router serves paginated rows of every browsable table plus row
    // `DELETE`. The credential tables sit behind the `NON_BROWSABLE_TABLES`
    // floor, but browsable rows still carry secrets in data columns (e.g.
    // a per-repo webhook secret kept in `cell.data`), and the only other
    // gates are the channel and a global role. On a mount whose channel gate
    // admits bearers, a token narrowed to a single RPC method could — without
    // this check — still bulk-read those rows and delete any browsable row,
    // which would make the scope badge in the token UI a lie, and a
    // method-allowlist-only design a false promise.
    if !auth.scope().admits_non_rpc_surface() {
        return Err(token_scope_surface_denied_response(TokenSurface::DbAdmin.capability()).into());
    }

    let client = state
        .gate
        .pool
        .get()
        .await
        .map_err(|e| db_unavailable_response_with_source("require_role pool", &e))?;

    // Acting-selector resolution — the authorization phase, between the
    // authority gates and the role gate exactly as the TS pipeline orders it
    // (401 → channel → scope → acting → role). One checkout serves the
    // resolution and the grant load, as `apply_authorization_phase` shares one
    // client.
    let actor = require_acting_actor(&client, &auth.account.id, acting, "db_admin").await?;
    let role_grants = query_role_grant_find_active_for_actor(&client, &actor.id)
        .await
        .map_err(|e| internal_error_response_with_source("require_role role grants", &e))?;
    let ctx = RequestActorContext {
        account: auth.account,
        actor,
        role_grants,
    };
    if ctx.has_scoped_role(state.required_role, None) {
        Ok(ctx)
    } else {
        Err(insufficient_permissions_response(&[state.required_role]).into())
    }
}
