//! Shared helpers for the REST route handlers.
//!
//! Small mechanical steps the REST handlers (and the non-RPC routes in
//! other spine crates) share — building the signed session-cookie response
//! headers, answering a created account, and resolving a REST `?acting=`
//! actor. Lifted here so the handlers don't repeat them and the wire output
//! stays identical across routes.
//!
//! [`require_acting_actor`] is the authorization-phase step every
//! actor-resolving REST surface runs between its authority gates and its role
//! gate, with the three denial bodies its TS twin emits;
//! [`reconfirm_route_role_snapshot`] is the pre-commit role snapshot reconfirm
//! such a surface's mutation runs last before its commit.

use axum::Json;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

use crate::account_schema::AccountRow;
use crate::actor_queries::{ResolveActingActorResult, resolve_acting_actor};
use crate::actor_schema::ActorRow;
use crate::audit_emitter::AuditEmitter;
use crate::keyring::Keyring;
use crate::request_context::{
    RequestActorContext, RoleSnapshotError, confirm_actor_role_grants_active,
    role_snapshot_refused_input,
};
use crate::session_cookie::{SessionCookieError, format_session_clear_cookie, sign_session_cookie};

/// A `HeaderMap` carrying one `Set-Cookie` line, or the logged `500` to
/// answer with when the cookie cannot be written.
///
/// A cookie the grammar cannot carry is a server fault — a cookie name that is
/// no `cookie-name`, which the boot refuses, or a token outside the
/// `cookie-octet`s, which the spine never mints — so the request fails loudly
/// rather than succeed without its cookie.
#[expect(
    clippy::result_large_err,
    reason = "Err is the ready-to-return axum Response — the spine REST handler idiom"
)]
pub(crate) fn set_cookie_header(
    context: &str,
    cookie: Result<String, SessionCookieError>,
) -> Result<HeaderMap, Response> {
    let cookie = cookie.map_err(|e| fuz_http::internal_error_response_with_source(context, &e))?;
    // cookie-octets and the fixed attributes are visible ASCII, which every
    // `HeaderValue` holds
    let value = axum::http::HeaderValue::try_from(cookie)
        .map_err(|e| fuz_http::internal_error_response_with_source(context, &e))?;
    let mut headers = HeaderMap::new();
    headers.insert(axum::http::header::SET_COOKIE, value);
    Ok(headers)
}

/// Build a fresh `HeaderMap` carrying the signed session cookie.
///
/// Signs `{session_token, expiry}` under `cookie_name` via the keyring
/// ([`sign_session_cookie`]) and inserts it as a `Set-Cookie` header.
///
/// # Errors
///
/// The `500 internal_error` response, its cause logged, when the cookie
/// cannot be written ([`SessionCookieError`]).
#[expect(
    clippy::result_large_err,
    reason = "Err is the ready-to-return axum Response — the spine REST handler idiom"
)]
pub fn session_cookie_header(
    keyring: &Keyring,
    token: &str,
    cookie_name: &str,
) -> Result<HeaderMap, Response> {
    set_cookie_header(
        "session cookie could not be written",
        sign_session_cookie(keyring, token, cookie_name),
    )
}

/// Build a fresh `HeaderMap` carrying the `Set-Cookie` that clears the
/// session cookie ([`format_session_clear_cookie`]).
///
/// # Errors
///
/// The `500 internal_error` response, its cause logged, when `cookie_name` is
/// not an RFC 6265 `cookie-name`.
#[expect(
    clippy::result_large_err,
    reason = "Err is the ready-to-return axum Response — the spine REST handler idiom"
)]
pub fn clear_session_cookie_header(cookie_name: &str) -> Result<HeaderMap, Response> {
    set_cookie_header(
        "session cookie could not be cleared",
        format_session_clear_cookie(cookie_name),
    )
}

/// The `200` of a route that created an account and signed it in, `headers`
/// carrying its session cookie: `{ok, account: {id, username}, actor: {id}}`,
/// the shape of `fuz_app`'s `SignupOutput` and `BootstrapOutput`.
///
/// The ids are in the answer so a caller learns what it created without a
/// follow-up `account_verify`; `fuz_app`'s cross-process test setup reads them.
pub(crate) fn account_created_response(
    headers: HeaderMap,
    account: &AccountRow,
    actor: &ActorRow,
) -> Response {
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "ok": true,
            "account": {
                "id": account.id.to_string(),
                "username": account.username,
            },
            "actor": {
                "id": actor.id.to_string(),
            },
        })),
    )
        .into_response()
}

/// Resolve the request's acting actor, or return the denial its TS twin emits.
///
/// The authorization phase of a hand-mounted REST surface, in the pipeline
/// position `401 → channel → scope → **acting** → role`. Wraps
/// [`resolve_acting_actor`] with the flat-REST bodies `fuz_app`'s dispatcher
/// returns for every route declaring `auth.actor !== 'none'`:
///
/// - [`ActorRequired`](ResolveActingActorResult::ActorRequired) → 400
///   `{error: "actor_required", available: [{id, name}]}` — a multi-actor
///   account must pick; never a silent choice.
/// - [`ActorNotOnAccount`](ResolveActingActorResult::ActorNotOnAccount) → 400
///   `{error: "actor_not_on_account"}`, opaque: the available list is
///   deliberately **not** echoed, so a foreign `acting` learns nothing about
///   the account it guessed at.
/// - [`NoActors`](ResolveActingActorResult::NoActors) → 500
///   `{error: "no_actors_on_account"}`. A signup-invariant violation, not a
///   client error, so it is logged and reported as the server fault it is.
/// - [`AccountRemoved`](ResolveActingActorResult::AccountRemoved) → 401
///   `{error: "authentication_required"}`: the account was removed since its
///   credential was read, the dead credential's answer.
///
/// A query failure is the same 500 as any other (503 when it timed out), with the detail left in the
/// `tracing::error!` breadcrumb rather than on the wire.
///
/// The **returned actor is the one a role gate must read grants from** — the
/// spine's security-critical rule is that the role 403 runs over the resolved
/// actor's `role_grants`, never a credential-bound actor.
/// `fuz_fact_serving`'s bare route, `fuz_realtime`'s audit stream,
/// `fuz_actions`'s WS upgrade, and `fuz_db_admin`'s role gate do exactly that.
///
/// # Errors
///
/// Returns the ready-to-return denial `Response` (`Err`) when the selector
/// fails to resolve or the query fails.
#[expect(
    clippy::result_large_err,
    reason = "Err is the ready-to-return axum Response — the spine's REST handler idiom"
)]
pub async fn require_acting_actor(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    account_id: &Uuid,
    acting: Option<Uuid>,
    context: &'static str,
) -> Result<ActorRow, Response> {
    let resolved = resolve_acting_actor(client, account_id, acting)
        .await
        .map_err(|e| {
            tracing::error!(
                error = %fuz_sys::cli::format_error_chain(&e),
                context,
                "acting-actor resolution failed"
            );
            if fuz_http::is_unavailable_in_chain(&e) {
                fuz_http::db_unavailable_response()
            } else {
                fuz_http::internal_error_response()
            }
        })?;
    match resolved {
        ResolveActingActorResult::Resolved(actor) => Ok(actor),
        ResolveActingActorResult::ActorNotOnAccount => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "actor_not_on_account"})),
        )
            .into_response()),
        ResolveActingActorResult::ActorRequired { available } => {
            let available: Vec<serde_json::Value> = available
                .iter()
                .map(|a| serde_json::json!({"id": a.id, "name": a.name}))
                .collect();
            Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "actor_required", "available": available})),
            )
                .into_response())
        }
        ResolveActingActorResult::AccountRemoved => {
            Err(fuz_http::authentication_required_response())
        }
        ResolveActingActorResult::NoActors => {
            tracing::error!(%account_id, context, "account has no active actors");
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "no_actors_on_account"})),
            )
                .into_response())
        }
    }
}

/// The `503` a route answers when its password work was refused at
/// admission ([`crate::PasswordWorkBusy`]).
///
/// The flat `service_unavailable` body of [`fuz_http::db_unavailable_response`], logged as a warning naming
/// `route`. The caller returns it before settling any rate-limit reservation,
/// so the refusal charges nothing.
#[must_use]
pub fn password_work_busy_response(route: &'static str) -> Response {
    tracing::warn!(route, "password work at capacity: answering 503");
    fuz_http::db_unavailable_response()
}

/// Reconfirm a REST mutation's role snapshot under lock, in its transaction —
/// what an actor-resolving REST route calls last before `commit_checked`, the
/// route form of the dispatcher's pre-commit reconfirm.
///
/// [`confirm_actor_role_grants_active`] locks every grant of `ctx`'s snapshot
/// `FOR SHARE`, so a revoke in flight is waited on, and a grant revoked since
/// admission — of any role, as on the TS twin — refuses: the
/// `role_snapshot_refused` row is written on the pool
/// ([`role_snapshot_refused_input`], surface `"route"`, `route` the route as
/// `<METHOD> <path pattern>` in the TS form, `:params` and the mount's prefix
/// included) so it outlives the rollback, and the 403
/// `{"error": "role_revoked"}` is returned for the caller to answer after
/// dropping the transaction, which rolls the mutation back. The TS route
/// runner does the same through `transaction_with_post_commit_rollback`.
/// The action twin is [`crate::refuse_role_snapshot`].
///
/// # Errors
///
/// Returns the 403 `role_revoked` `Response` (`Err`) when a grant of the
/// snapshot was revoked, or a logged 500 on a DB failure (503 when the
/// database is unavailable: a deadlock, a timed-out statement).
#[expect(
    clippy::result_large_err,
    reason = "Err is the ready-to-return axum Response — the spine REST handler idiom"
)]
pub async fn reconfirm_route_role_snapshot(
    tx: &(impl deadpool_postgres::GenericClient + ?Sized),
    audit: &std::sync::Arc<AuditEmitter>,
    ctx: &RequestActorContext,
    route: &str,
    ip: &str,
) -> Result<(), Response> {
    match confirm_actor_role_grants_active(tx, ctx).await {
        Ok(()) => Ok(()),
        Err(RoleSnapshotError::Revoked { revoked_grant_ids }) => {
            // the one row the refusal leaves, on the pool: the mutation's
            // success rows roll back with it
            drop(audit.emit(role_snapshot_refused_input(
                ctx.actor.id,
                ctx.account.id,
                ("route", route),
                &revoked_grant_ids,
                Some(ip.to_owned()),
            )));
            Err(fuz_http::rest_error_response(
                StatusCode::FORBIDDEN,
                fuz_http::ROLE_REVOKED_REASON,
            ))
        }
        Err(RoleSnapshotError::Db(e)) => Err(fuz_http::internal_error_response_with_source(
            "role snapshot reconfirm",
            &e,
        )),
    }
}
