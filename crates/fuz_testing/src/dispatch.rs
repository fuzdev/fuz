//! Drive the action dispatcher (`fuz_actions::perform_action`) directly, as a
//! transport would, for a suite that tests actions without HTTP or a socket.
//!
//! The overview is the crate doc § The dispatcher harness.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a test harness: a setup fault or a failed check panics loudly, and the in-tests carve-out doesn't reach a library module"
)]

use std::sync::{Arc, OnceLock};

use axum::http::StatusCode;
use fuz_actions::perform_action::{PerformActionInput, PerformActionOptions, perform_action};
use fuz_actions::{ActionOutput, ActionRateLimits, ActionRegistry, ActionSpec};
use fuz_auth::ResolvedAuth;
use fuz_auth::{
    AccountActionContext, AccountRow, ActorRow, AuditEmitter, AuthenticatedActionContext,
    ConnectionCloser, CredentialType, NoopAuditPostCommit, NoopConnectionCloser,
    NoopNotificationSender, NotificationSender, RateLimiterMode, RequestActorContext,
    RequestContext,
};
use fuz_db::Pool;
use fuz_http::{JsonrpcError, JsonrpcErrorCode};
use fuz_realtime::ConnectionId;
use serde_json::{Value, json};
use uuid::Uuid;

/// Dispatcher options over `specs` on `pool`: an audit emitter on the pool, a
/// no-op connection closer and notification sender, the HTTP no-op peer, and
/// the action limiters disabled for testing.
///
/// A suite that observes a side channel, or shares the emitter or closer with
/// the specs it built, sets that field with the struct-update syntax
/// (`PerformActionOptions { connection_closer, ..dispatch_options(pool, specs) }`).
///
/// # Panics
///
/// When `specs` don't compile into a registry (a duplicate method).
#[must_use]
pub fn dispatch_options(pool: &Pool, specs: Vec<ActionSpec>) -> PerformActionOptions {
    PerformActionOptions {
        pool: pool.clone(),
        registry: Arc::new(ActionRegistry::compile(specs).expect("the specs compile")),
        audit: Arc::new(AuditEmitter::new(pool.clone(), Arc::default())),
        connection_closer: Arc::new(NoopConnectionCloser),
        notification_sender: Arc::new(NoopNotificationSender),
        peer: fuz_realtime::noop_action_peer(),
        rate_limits: ActionRateLimits::defaults(RateLimiterMode::DisabledForTesting),
    }
}

/// A dispatched call's outcome.
pub type RpcResult = Result<ActionOutput, JsonrpcError>;

/// One call for [`perform_call`].
///
/// [`Self::new`] sends no client address and no connection, as [`perform_as`]
/// does; a test about either sets the field with the struct-update syntax
/// (`RpcCall { client_ip: Some("203.0.113.7"), ..RpcCall::new(method, params, None) }`).
#[derive(Debug, Clone)]
pub struct RpcCall<'a> {
    /// The method dispatched.
    pub method: &'a str,
    /// Its params, unvalidated.
    pub params: Value,
    /// A credential the test resolved itself
    /// ([`crate::resolve_test_credential`]), or `None` for an unauthenticated
    /// call.
    pub auth: Option<&'a ResolvedAuth>,
    /// The caller's address. Every call without one shares a single bucket of
    /// an IP-keyed limiter, so a test of a per-IP budget names two addresses.
    pub client_ip: Option<&'a str>,
    /// The WebSocket the call arrived on.
    pub connection_id: Option<ConnectionId>,
}

impl<'a> RpcCall<'a> {
    /// `method` with `params` under `auth`, from no known address, over no
    /// connection.
    #[must_use]
    pub const fn new(method: &'a str, params: Value, auth: Option<&'a ResolvedAuth>) -> Self {
        Self {
            method,
            params,
            auth,
            client_ip: None,
            connection_id: None,
        }
    }
}

/// Dispatch `call`.
///
/// # Errors
///
/// The dispatcher's refusal, or the handler's error.
pub async fn perform_call(options: &PerformActionOptions, call: RpcCall<'_>) -> RpcResult {
    let RpcCall {
        method,
        params,
        auth,
        client_ip,
        connection_id,
    } = call;
    let input = PerformActionInput {
        method,
        params,
        request_id: &json!(1),
        auth,
        client_ip: client_ip.map(str::to_owned),
        connection_id,
        notify: &fuz_realtime::http_noop_notify,
        signal: &fuz_realtime::SignalToken::new(),
    };
    perform_action(input, options).await
}

/// [`perform_call`] as `account_id`, over a fresh full-scope credential of
/// `credential_type` resolved through the credential walk.
///
/// # Errors
///
/// The dispatcher's refusal, or the handler's error.
///
/// # Panics
///
/// As [`crate::resolve_test_credential`]: the account doesn't resolve, or a
/// database fault minting its credential.
pub async fn perform_as(
    options: &PerformActionOptions,
    method: &str,
    params: Value,
    account_id: Uuid,
    credential_type: CredentialType,
) -> RpcResult {
    let auth = crate::resolve_test_credential(&options.pool, account_id, credential_type).await;
    perform_call(options, RpcCall::new(method, params, Some(&auth))).await
}

/// The success payload of a dispatched call, as its envelope's `result`
/// carries it.
///
/// # Panics
///
/// When the call failed, naming its status and error, or its output doesn't
/// render.
#[track_caller]
pub fn assert_rpc_ok(result: RpcResult) -> Value {
    match result {
        Ok(output) => output.to_value().expect("the output renders"),
        Err(error) => {
            let status = fuz_http::jsonrpc_error_code_to_http_status(error.code);
            panic!("expected Ok, got {status}: {error:?}")
        }
    }
}

/// The HTTP status and `data.reason` of a refused call — what a test of a
/// refusal compares.
///
/// # Panics
///
/// When the call succeeded.
#[track_caller]
pub fn rpc_refusal(result: &RpcResult) -> (StatusCode, Option<&str>) {
    match result {
        Err(error) => (
            fuz_http::jsonrpc_error_code_to_http_status(error.code),
            error
                .data
                .as_ref()
                .and_then(|data| data.get("reason"))
                .and_then(Value::as_str),
        ),
        Ok(output) => panic!("expected a refusal, got Ok: {output:?}"),
    }
}

/// Assert a call was refused with `status` and `data.reason` `reason`.
///
/// # Panics
///
/// When the call succeeded, or was refused with another status or reason.
#[track_caller]
pub fn assert_rpc_err(result: &RpcResult, status: StatusCode, reason: &str) {
    assert_eq!(
        rpc_refusal(result),
        (status, Some(reason)),
        "the refusal: {result:?}"
    );
}

/// Assert `error` is the fixed input-validation refusal
/// [`fuz_http::invalid_input_params`] builds: `invalid_params` with the
/// generic message, and `data` exactly `{reason}` when `reason` is given, else
/// none.
///
/// A refusal that names the field or the rule, or carries another `data`,
/// fails. In a test of many inputs, name the input where the refusal is
/// unwrapped (`.expect_err(case)`).
///
/// # Panics
///
/// When any of the three differs, printing the error.
#[track_caller]
pub fn assert_invalid_input_params(error: &JsonrpcError, reason: Option<&str>) {
    assert_eq!(
        error.code,
        JsonrpcErrorCode::InvalidParams,
        "the refusal: {error:?}"
    );
    assert_eq!(
        error.message,
        fuz_http::INVALID_PARAMS_MESSAGE,
        "the refusal: {error:?}"
    );
    assert_eq!(
        error.data,
        reason.map(|reason| json!({"reason": reason})),
        "the refusal: {error:?}"
    );
}

/// The acting actor `actor_id` as a handler sees it: its actor and account
/// rows and its active grants, read from the database.
///
/// For a test that calls a spine handler phase directly
/// ([`handler_context`]), such as a race test running the spine's own
/// `account_purge` phases (`fuz_auth::account_purge_lock`,
/// `fuz_auth::account_purge_cascade`) in a transaction it holds.
///
/// # Panics
///
/// When the actor doesn't exist, or on a database fault: a setup fault.
pub async fn request_actor_context(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    actor_id: Uuid,
) -> RequestActorContext {
    let row = client
        .query_one(
            "SELECT ac.id, ac.account_id, ac.name, a.username
             FROM actor ac JOIN account a ON a.id = ac.account_id
             WHERE ac.id = $1",
            &[&actor_id],
        )
        .await
        .expect("the acting actor exists");
    let account_id: Uuid = row.get(1);
    let role_grants =
        fuz_auth::actor_queries::query_role_grant_find_active_for_actor(client, &actor_id)
            .await
            .expect("the acting actor's grants");
    RequestActorContext {
        account: AccountRow {
            id: account_id,
            username: row.get(3),
        },
        actor: ActorRow {
            id: row.get(0),
            account_id,
            name: row.get(2),
        },
        role_grants,
    }
}

/// A handler's context for `auth`, with inert side channels.
///
/// As the dispatcher builds one for a session request from the loopback, but
/// with no post-commit fan-out (an in-transaction audit row is written at
/// once, its listeners never told), no connection closes, and no
/// notifications.
#[must_use]
pub fn handler_context<'a>(
    auth: &'a RequestActorContext,
    audit: &'a Arc<AuditEmitter>,
) -> AuthenticatedActionContext<'a> {
    AuthenticatedActionContext {
        auth,
        credential_type: Some(CredentialType::Session),
        audit,
        post_commit: &NoopAuditPostCommit,
        connection_closer: inert_closer(),
        notification_sender: inert_notification_sender(),
        client_ip: Some("127.0.0.1".to_owned()),
    }
}

/// [`handler_context`] for a handler of an account-grain action, which has no
/// acting actor.
///
/// It names no session. A test about the caller's own sets it with the
/// struct-update syntax (`AccountActionContext { session_hash: Some(&hash),
/// ..account_handler_context(auth, audit) }`).
#[must_use]
pub fn account_handler_context<'a>(
    auth: &'a RequestContext,
    audit: &'a Arc<AuditEmitter>,
) -> AccountActionContext<'a> {
    AccountActionContext {
        auth,
        credential_type: Some(CredentialType::Session),
        session_hash: None,
        audit,
        post_commit: &NoopAuditPostCommit,
        connection_closer: inert_closer(),
        notification_sender: inert_notification_sender(),
        client_ip: Some("127.0.0.1".to_owned()),
    }
}

fn inert_closer() -> &'static Arc<dyn ConnectionCloser> {
    static CLOSER: OnceLock<Arc<dyn ConnectionCloser>> = OnceLock::new();
    CLOSER.get_or_init(|| Arc::new(NoopConnectionCloser))
}

fn inert_notification_sender() -> &'static Arc<dyn NotificationSender> {
    static SENDER: OnceLock<Arc<dyn NotificationSender>> = OnceLock::new();
    SENDER.get_or_init(|| Arc::new(NoopNotificationSender))
}

#[cfg(test)]
mod tests {
    use fuz_http::{invalid_input_params, invalid_params};

    use super::*;

    #[test]
    fn the_fixed_input_refusal_passes_with_and_without_a_reason() {
        assert_invalid_input_params(&invalid_input_params("x", None), None);
        assert_invalid_input_params(&invalid_input_params("x", Some("r")), Some("r"));
    }

    #[test]
    #[should_panic(expected = "InternalError")]
    fn another_code_is_not_the_fixed_refusal() {
        let mut error = invalid_input_params("x", None);
        error.code = JsonrpcErrorCode::InternalError;
        assert_invalid_input_params(&error, None);
    }

    #[test]
    #[should_panic(expected = "'limit' is too large")]
    fn a_message_naming_the_field_is_not_the_fixed_refusal() {
        assert_invalid_input_params(&invalid_params("'limit' is too large", None), None);
    }

    #[test]
    #[should_panic(expected = "stray")]
    fn a_stray_data_is_not_the_fixed_refusal() {
        assert_invalid_input_params(&invalid_input_params("x", Some("stray")), None);
    }

    #[test]
    #[should_panic(expected = "another")]
    fn another_reason_is_not_the_fixed_refusal() {
        assert_invalid_input_params(&invalid_input_params("x", Some("another")), Some("r"));
    }
}
