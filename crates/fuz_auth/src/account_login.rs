//! `POST /api/account/login` — username-or-email/password → session cookie.
//!
//! Converged with `fuz_app`: the submitted identifier is matched against username **or** email
//! (`query_account_with_password_hash`), supporting a single login field
//! that accepts either. Identifier canonicalization at the boundary
//! (`fuz_http::trim_js_whitespace` — the JS `String.prototype.trim` set, not
//! Rust's `trim` — then lowercased); a per-IP rate limit before any DB work, a
//! per-account one after the lookup and before argon2, and a per-account bound
//! on successful logins before the argon2 verify; dummy-hash timing
//! equalization on missing accounts; audit row on both success and failure —
//! the success row written in the session's transaction, last before its
//! commit, so a refused row mints no session; the failure row spawned on the
//! pool, never holding the 401. The audit `username` metadata field carries the
//! canonicalized identifier as submitted (the email on an email login),
//! matching the TS side.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use fuz_db::commit_checked;
use fuz_http::{db_unavailable_response_with_source, internal_error_response_with_source};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::account_queries::{query_account_lock_verified, query_account_with_password_hash};
use crate::account_rate_keys::{login_account_rate_key, login_name_rate_key};
use crate::account_route_state::AccountRouteState;
use crate::account_schema::AccountWithPasswordHash;
use crate::audit_emitter::{
    AuditLogInput, CollectingAuditPostCommit, emit_failure_row, route_audit_emit,
};
use crate::audit_event_type::AuditEventType;
use crate::connection_closer::{ConnectionCloseTarget, close_after_failed_commit};
use crate::password::PASSWORD_LENGTH_MAX;
use crate::password_hasher::PasswordWorkBusy;
use crate::primitive_schemas::USERNAME_PROVIDED_LENGTH_MAX;
use crate::rate_limiter::{RESERVATION_WAIT_MAX, reserve_optional};
use crate::route_helpers::{password_work_busy_response, session_cookie_header};
use crate::route_response::rate_limit_exceeded;
use crate::session_queries::{CappedSession, create_capped_session};
use crate::timing::{compute_fail_deadline, wait_for_deadline};
use fuz_http::ClientIp;

// -- Tunables -------------------------------------------------------------

/// Default minimum wall-clock time (ms) for a login 401 denial response.
///
/// Converges to the TS twin's `DEFAULT_LOGIN_FAIL_FLOOR_MS` in
/// `fuz_app`'s `account_routes.ts`. Floors both 401 paths (no account /
/// wrong password) so the DB-presence + verify timing delta between them
/// isn't an enumeration oracle; 429 stays fast. See [`crate::timing`] for
/// the eager-deadline mechanism that makes the observed response time
/// `max(work, floor)` rather than `work + floor`. Every production consumer
/// (and its `testing_*` binary) passes it as
/// [`AccountRouteState::login_fail_floor_ms`]; only `testing_spine_stub` and
/// in-process tests pass `0`, which [`crate::account_router::account_router`]
/// announces with a stderr banner.
pub const DEFAULT_LOGIN_FAIL_FLOOR_MS: u64 = 250;

/// Default uniform jitter window (±ms) layered on the login floor.
///
/// Converges to the TS twin's `DEFAULT_LOGIN_FAIL_JITTER_MS`. Production
/// consumers pass it as [`AccountRouteState::login_fail_jitter_ms`].
pub const DEFAULT_LOGIN_FAIL_JITTER_MS: u64 = 25;

/// Login request body.
///
/// `deny_unknown_fields` mirrors the TS `LoginInput`, a strict `fuz_schema` `object` — an
/// extra body key fails deserialization and the handler maps it to
/// `400 invalid_request_body` (not silently ignored), matching the TS
/// contract and closing a mass-assignment-style surprise on future fields.
///
/// `Debug` redacts the password.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginInput {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for LoginInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginInput")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Serialize)]
struct LoginSuccess {
    ok: bool,
}

/// `POST /login` handler.
///
/// Takes the raw `Bytes` body (not `Json<LoginInput>`) so the origin check
/// runs before body parsing — matching TS middleware order (origin → input
/// validation) — and so a refused body answers the twin's `400`
/// (`fuz_http::parse_json_body`) rather than axum's default `422`. Mirrors
/// `account_password`'s body-handling shape.
pub async fn login_handler(
    State(state): State<AccountRouteState>,
    client_ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(refused) = state.gate.check_origin(&headers) {
        return refused;
    }
    if !fuz_http::is_json_content_type(&headers) {
        return fuz_http::unsupported_content_type_response();
    }

    let (input, _body_charge): (LoginInput, _) =
        match fuz_http::parse_json_body(&body, &state.inbound_budget) {
            Ok(parsed) => parsed,
            Err(refused) => return refused,
        };

    let client_ip_str = ClientIp::as_str_or_unresolved(client_ip.as_ref()).to_owned();
    match login_inner(&state, client_ip_str, input).await {
        Ok(response) | Err(response) => response,
    }
}

#[expect(
    clippy::result_large_err,
    reason = "Err is the ready-to-return axum Response — the spine's REST handler idiom"
)]
async fn login_inner(
    state: &AccountRouteState,
    client_ip: String,
    input: LoginInput,
) -> Result<Response, Response> {
    // Input validation mirrors the TS `LoginInput` schema
    // (`UsernameProvided` min 1 / max 255 / non-empty-after-trim;
    // `PasswordProvided` min 1 / max 300) — every violation is a malformed
    // body, so they share the canonical `invalid_request_body` reason rather
    // than bespoke strings or a fall-through to a lookup-miss 401.
    // `UsernameProvided`'s ceiling, in the UTF-16 code units its
    // `bounded_string` counts — the bound runs on the raw string, before the schema's canonicalizing
    // `.trim().toLowerCase()`, so the bound is measured pre-trim here too.
    if input.username.is_empty()
        || input.username.encode_utf16().count() > USERNAME_PROVIDED_LENGTH_MAX
    {
        return Err(fuz_http::invalid_request_body_response());
    }
    // `PasswordProvided`'s bounds, in the UTF-16 code units its
    // `bounded_string` counts — the minimum of 1 is emptiness only, so an account minted under an earlier
    // policy still authenticates.
    let password_len = crate::password_length(&input.password);
    if !(crate::PASSWORD_PROVIDED_LENGTH_MIN..=PASSWORD_LENGTH_MAX).contains(&password_len) {
        return Err(fuz_http::invalid_request_body_response());
    }

    // `UsernameProvided` trims with JS `String.prototype.trim`, whose set is
    // not `str::trim`'s (U+FEFF in, U+0085 out) — trim exactly what it trims.
    let canonical_username = fuz_http::trim_js_whitespace(&input.username).to_lowercase();
    if canonical_username.is_empty() {
        return Err(fuz_http::invalid_request_body_response());
    }

    // Reserve, not check: the attempt counts against the per-IP cap from here
    // until it settles below, so a concurrent burst can't all pass before any
    // of it records. A key at its cap only because of attempts in flight waits
    // briefly for a slot (`RESERVATION_WAIT_MAX`) rather than refusing a burst
    // of correct logins outright. Order: IP, then the lookup, then the account
    // (its key is the looked-up id). A wait on the account bucket keeps the IP
    // slot: it belongs to the same address, the wait is bounded, and giving it
    // up would let that address exceed its cap meanwhile. Every early return
    // drops — releases — what it holds.
    // Keyed by the address's rate-limit key (an IPv6 client's `/64`); the
    // audit rows below keep the full address.
    let mut ip_reservation = reserve_optional(
        state.login_ip_rate_limiter.as_deref(),
        &fuz_http::rate_limit_ip_key(&client_ip),
        RESERVATION_WAIT_MAX,
    )
    .await
    .map_err(|limited| rate_limit_exceeded(limited.retry_after))?;

    // Eager deadline: capture the absolute `Instant` here — after the 429
    // short-circuit (which stays fast) and before the account lookup +
    // password verify — so the wall-clock budget runs concurrently with
    // that work. Floors both 401 paths so the DB-presence + verify timing
    // delta between "no such account" and "account exists, wrong password"
    // can't be used as a username-enumeration oracle. Converges to the TS
    // login floor in `fuz_app`'s `account_routes.ts`. See `crate::timing`
    // for the `max(work, floor)` invariant. 429 and success do not wait.
    // The floor and jitter come from `state` (production passes
    // `DEFAULT_LOGIN_FAIL_FLOOR_MS` / `DEFAULT_LOGIN_FAIL_JITTER_MS`; test
    // binaries may pass `0`), so a floor of `0` yields no deadline.
    // The observable floor is pinned end-to-end by `tests/login.rs`
    // (`login_*_401_takes_at_least_the_floor`, the twin of `fuz_app`'s
    // `login_timing.db.test.ts`, plus `login_zero_floor_401_does_not_wait`
    // for the configured `0`); the `timing.rs` unit tests pin the
    // `max(work, floor)` mechanism under a paused clock.
    let fail_deadline =
        compute_fail_deadline(state.login_fail_floor_ms, state.login_fail_jitter_ms);

    // The lookup's connection is scoped to the lookup: it is back in the pool
    // before the Argon2 verify below, which can wait for a permit (see
    // `password_argon2`) and must not hold a client while it does. Nothing
    // was guarded by holding it: the lookup is a plain read outside any
    // transaction, so the row could change between it and the verify either
    // way — which is why the session insert below runs in a transaction of its
    // own that re-reads the row under a lock first.
    let account_with_hash = {
        let client = state
            .gate
            .pool
            .get()
            .await
            .map_err(|e| db_unavailable_response_with_source("login: db pool error", &e))?;
        query_account_with_password_hash(&client, &canonical_username)
            .await
            .map_err(|e| internal_error_response_with_source("login: account query failed", &e))?
    };

    let resolved_account_id: Option<uuid::Uuid> = account_with_hash.as_ref().map(|r| r.id);
    let account_rate_key = account_with_hash.as_ref().map_or_else(
        || login_name_rate_key(&canonical_username),
        |row| login_account_rate_key(row.id),
    );
    let mut account_reservation = reserve_optional(
        state.login_account_rate_limiter.as_deref(),
        &account_rate_key,
        RESERVATION_WAIT_MAX,
    )
    .await
    .map_err(|limited| rate_limit_exceeded(limited.retry_after))?;

    // The success bucket, keyed by the resolved account's id and charged only
    // once a session is minted: it bounds how fast one credential mints
    // sessions, which the failure buckets above never see (a success resets
    // the account one). Reserved before the verify so a full bucket answers
    // the same fast 429 as the others — no floor, no audit row, no Argon2
    // work. Every path but a mint releases it, a wrong password and a
    // cancelled request included, so guesses never spend it. An unknown
    // account reserves nothing.
    let success_reservation = reserve_optional(
        state
            .login_success_rate_limiter
            .as_deref()
            .filter(|_| resolved_account_id.is_some()),
        &resolved_account_id.map_or_else(String::new, |id| id.to_string()),
        RESERVATION_WAIT_MAX,
    )
    .await
    .map_err(|limited| rate_limit_exceeded(limited.retry_after))?;

    let dummy_hash = state.password_hasher.dummy_hash().to_owned();
    let (password_hash, account) = match account_with_hash {
        Some(row) => (row.password_hash.clone(), Some(row)),
        None => (dummy_hash, None),
    };

    // A request dropped mid-verify (a client that disconnects) is charged to
    // both buckets: the Argon2 work it started runs on regardless, and the
    // twin settles every attempt that reaches its verify.
    let verify = state
        .password_hasher
        .verify(input.password.clone(), password_hash);
    // A verify refused at admission (the gate is full) is a busy server, not
    // a wrong password: 503, and the reservations drop unsettled, so neither
    // bucket is charged.
    let password_valid = ip_reservation
        .charge_if_cancelled(account_reservation.charge_if_cancelled(verify))
        .await
        .map_err(|_: PasswordWorkBusy| password_work_busy_response("login"))?;

    // `create_capped_session` is an INSERT + a cap eviction, which are only
    // atomic inside a transaction. The transaction is opened here rather than
    // around the whole handler so it never spans the Argon2 verify above — it
    // covers the account lock and the two statements that must not be
    // observed apart. It bounds one creator, not concurrent ones — see
    // `query_session_enforce_limit`. It first locks the account row as the
    // verify read it — live, the verified hash — so a password change or a
    // delete that committed since mints nothing, and one still to commit waits
    // and then revokes this session (`query_account_lock_verified`).
    let post_commit = CollectingAuditPostCommit::default();
    let minted = match account.filter(|_| password_valid) {
        Some(account) => mint_login_session(state, &account, &client_ip, &post_commit)
            .await?
            .map(|minted| (account, minted.session, minted.response_headers)),
        None => None,
    };

    // A wrong password, and a right one whose account changed under it, are
    // one refusal: the same answer, charge, and audit row, so the caller can't
    // learn the password was right a moment ago.
    let Some((account, session, response_headers)) = minted else {
        // One failed credential check, charged to both buckets — the account
        // one keyed by the canonical username on the unknown-account path, so
        // misses against a nonexistent account share one bucket too.
        ip_reservation.record();
        account_reservation.record();
        success_reservation.release();
        let failure_account_id = resolved_account_id;
        let mut input = AuditLogInput::for_event(AuditEventType::Login)
            .failure()
            .ip(Some(client_ip.clone()))
            .metadata(json!({"username": canonical_username}));
        // `failure_account_id` is `Option<Uuid>` — known when the account
        // resolved before the password check failed, `None` when no such
        // username exists. The builder's `.account` takes `Uuid`; thread
        // the Option through the field directly.
        input.account_id = failure_account_id;
        emit_failure_row(&state.audit, input);
        // Single 401 site for the no-account, wrong-password, and changed-account
        // paths, so the floor wait threads through here once — masking the
        // timing delta between them. 429 returns above without waiting; the
        // success path below does not wait either.
        wait_for_deadline(fail_deadline).await;
        return Err(fuz_http::rest_error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
        ));
    };

    // Account-grain only — the IP-aggregate bucket is deliberately left alone.
    // See `RateLimiter::reset`: zeroing it here let an attacker holding any one
    // credential interleave their own successful logins with guesses against
    // arbitrary victim usernames and spray indefinitely from a single address.
    // A success records nothing on the failure buckets: both reservations
    // are released. It records on the success bucket, which nothing resets.
    ip_reservation.release();
    account_reservation.release();
    success_reservation.record();
    if let Some(ref limiter) = state.login_account_rate_limiter {
        limiter.reset(&account_rate_key);
    }

    // The sessions the cap evicted are gone from the table, but not from the
    // connections they opened — neither a WebSocket nor an SSE stream checks
    // its session again. Close them now that the eviction has committed,
    // through the closer that reaches both transports. No audit row of their
    // own: fuz_app's event registry has no eviction event, and the `login` row
    // records the cause.
    for evicted_hash in &session.evicted {
        state
            .connection_closer
            .close_connections(&ConnectionCloseTarget::Session(evicted_hash.clone()));
    }
    // the `login` row's listener fan-out, now that the row has committed
    post_commit.drain().await;

    tracing::info!(username = %account.username, "login successful");

    Ok((
        StatusCode::OK,
        response_headers,
        Json(LoginSuccess { ok: true }),
    )
        .into_response())
}

/// What a committed login transaction minted: the session and the response
/// headers carrying its signed cookie.
struct MintedSession {
    session: CappedSession,
    response_headers: HeaderMap,
}

/// Mint the login's session in one transaction, when the account is still as
/// the verify read it: live, holding the verified hash.
///
/// The session's cookie is signed and its `login` success row written inside
/// the transaction, the row last before the commit, so a cookie that can't be
/// written or a refused row rolls the session back — never a 500 for a
/// committed login, never a session with no row. The row's listener fan-out
/// is queued on `post_commit`, for the caller to drain after the commit.
///
/// `None` when [`query_account_lock_verified`] finds it changed — nothing is
/// written and the transaction is rolled back. The commit is
/// [`commit_checked`], so a session is returned only for a commit the server
/// acknowledged.
///
/// # Errors
///
/// The 503 for a pool checkout, a timed-out statement, or a deadlock's victim,
/// the flat 500 for any other failure of the `BEGIN`, a statement, the cookie,
/// the audit row, or the
/// commit. A failure of the commit step itself may have landed the cap's
/// eviction, so it closes the evicted sessions' connections first.
#[expect(
    clippy::result_large_err,
    reason = "Err is the ready-to-return axum Response — the spine's REST handler idiom"
)]
async fn mint_login_session(
    state: &AccountRouteState,
    account: &AccountWithPasswordHash,
    client_ip: &str,
    post_commit: &CollectingAuditPostCommit,
) -> Result<Option<MintedSession>, Response> {
    let mut client = state
        .gate
        .pool
        .get()
        .await
        .map_err(|e| db_unavailable_response_with_source("login: db pool error", &e))?;
    // every early return drops `tx`, which rolls it back
    let tx = client
        .transaction()
        .await
        .map_err(|e| internal_error_response_with_source("login: transaction begin failed", &e))?;
    let verified = query_account_lock_verified(&tx, &account.id, &account.password_hash)
        .await
        .map_err(|e| internal_error_response_with_source("login: account lock failed", &e))?;
    if !verified {
        tx.rollback()
            .await
            .map_err(|e| internal_error_response_with_source("login: rollback failed", &e))?;
        return Ok(None);
    }
    let session = create_capped_session(&tx, &account.id)
        .await
        .map_err(|e| internal_error_response_with_source("login: session creation failed", &e))?;
    let response_headers = session_cookie_header(
        &state.gate.keyring,
        &session.token,
        state.gate.session_cookie_name,
    )?;
    route_audit_emit(
        &state.audit,
        post_commit,
        &tx,
        AuditLogInput::for_event(AuditEventType::Login)
            .account(account.id)
            .ip(Some(client_ip.to_owned())),
    )
    .await
    .map_err(|e| fuz_http::audit_emit_failed_response(&e))?;
    commit_checked(tx).await.map_err(|e| {
        // a commit step that failed may have landed the cap's eviction
        let evicted: Vec<_> = session
            .evicted
            .iter()
            .map(|hash| ConnectionCloseTarget::Session(hash.clone()))
            .collect();
        close_after_failed_commit(&e, state.connection_closer.as_ref(), &evicted, "/login");
        internal_error_response_with_source("login: commit failed", &e)
    })?;
    Ok(Some(MintedSession {
        session,
        response_headers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_input_debug_redacts_the_password() {
        let input = LoginInput {
            username: "returning_user".to_owned(),
            password: "login-password-Ys3dF6".to_owned(),
        };
        let rendered = format!("{input:?}");
        assert!(!rendered.contains("login-password-Ys3dF6"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(rendered.contains("returning_user"), "{rendered}");
    }
}
