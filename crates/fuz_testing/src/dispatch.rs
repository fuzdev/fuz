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
    AccountRow, ActorRow, AuditEmitter, AuthenticatedActionContext, ConnectionCloser,
    CredentialType, NoopAuditPostCommit, NoopConnectionCloser, NoopNotificationSender,
    NotificationSender, RateLimiterMode, RequestActorContext,
};
use fuz_db::Pool;
use fuz_http::JsonrpcError;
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

/// Dispatch `method` with `params` as `account_id`, over a fresh full-scope
/// credential of `credential_type` resolved through the credential walk.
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
) -> Result<ActionOutput, JsonrpcError> {
    let auth = crate::resolve_test_credential(&options.pool, account_id, credential_type).await;
    perform_with_auth(options, method, params, Some(&auth)).await
}

/// Dispatch `method` with `params` under `auth` — a credential the test
/// resolved itself, or `None` for an unauthenticated call.
///
/// # Errors
///
/// The dispatcher's refusal, or the handler's error.
pub async fn perform_with_auth(
    options: &PerformActionOptions,
    method: &str,
    params: Value,
    auth: Option<&ResolvedAuth>,
) -> Result<ActionOutput, JsonrpcError> {
    let request_id = json!(1);
    let signal = fuz_realtime::SignalToken::new();
    let span = tracing::Span::none();
    let notify: &(dyn Fn(&str, &Value) + Send + Sync) = &fuz_realtime::http_no_op_notify;
    let input = PerformActionInput {
        method,
        params,
        request_id: &request_id,
        auth,
        client_ip: None,
        connection_id: None,
        notify,
        signal: &signal,
        log: &span,
    };
    perform_action(input, options).await
}

/// The success payload of a dispatched call, as its envelope's `result`
/// carries it.
///
/// # Panics
///
/// When the call failed, naming its status and error, or its output doesn't
/// render.
#[track_caller]
pub fn assert_rpc_ok(result: Result<ActionOutput, JsonrpcError>) -> Value {
    match result {
        Ok(output) => output.to_value().expect("the output renders"),
        Err(error) => {
            let status = fuz_http::error_code_to_http_status(error.code);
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
pub fn rpc_refusal(result: &Result<ActionOutput, JsonrpcError>) -> (StatusCode, Option<&str>) {
    match result {
        Err(error) => (
            fuz_http::error_code_to_http_status(error.code),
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
pub fn assert_rpc_err(
    result: &Result<ActionOutput, JsonrpcError>,
    status: StatusCode,
    reason: &str,
) {
    assert_eq!(
        rpc_refusal(result),
        (status, Some(reason)),
        "the refusal: {result:?}"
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
    static CLOSER: OnceLock<Arc<dyn ConnectionCloser>> = OnceLock::new();
    static SENDER: OnceLock<Arc<dyn NotificationSender>> = OnceLock::new();
    AuthenticatedActionContext {
        auth,
        credential_type: Some(CredentialType::Session),
        audit,
        post_commit: &NoopAuditPostCommit,
        connection_closer: CLOSER.get_or_init(|| Arc::new(NoopConnectionCloser)),
        notification_sender: SENDER.get_or_init(|| Arc::new(NoopNotificationSender)),
        client_ip: Some("127.0.0.1".to_owned()),
    }
}
