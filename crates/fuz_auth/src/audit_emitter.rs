//! Audit log emitter — write rows to `audit_log` + fan out to listeners.
//!
//! Mirrors `fuz_app`'s `audit_emitter.ts`. The bound emitter closes over a
//! [`Pool`] plus a listener chain, and fans each row it wrote out to every
//! listener as an [`Arc<AuditLogEvent>`](AuditLogEvent).
//!
//! ## Where a row is written
//!
//! The row's outcome alone decides ([`route_audit_emit`]), whatever its event,
//! a consumer's own included:
//!
//! - A **success** row is written in the transaction of the change it reports,
//!   so it is visible exactly when the change is: a refused INSERT rolls the
//!   change back and fails the request. A handler that owns its transaction
//!   passes a [`CollectingAuditPostCommit`] and drains it after the commit.
//!   `seq` is taken at the INSERT, so it follows INSERT order, not commit
//!   order: a reader can see a higher `seq` commit before a lower one.
//!   `created_at` (`DEFAULT NOW()`) is the transaction's start, the same
//!   instant as the rows the transaction wrote before it.
//! - A **failure** row is written on the pool, so the record of a refused
//!   attempt survives the rollback that discards it. The write is spawned, not
//!   awaited, so it never holds the response.
//!
//! That is [`route_audit_emit`]'s rule. [`AuditEmitter::emit`] called directly
//! writes any row on the pool, a success included, so don't use it for a row
//! that reports a change.
//!
//! So a revocation's row commits with the revocation, and the revocation
//! guard, which fires only on a written row, hears every one that committed.
//! A role revocation relies on it: no handler closes a
//! [`ConnectionCloseTarget::Role`], whose close comes only from its audit row.
//!
//! ## Failure mode
//!
//! A pool write is fail-open: a failed checkout or INSERT drops the row and
//! the request goes on — auth flows must not break because the audit table is
//! unreachable. The drop is logged at `error` as one structured line carrying
//! the whole row ([`dropped_row_json`]), so the record survives in the log
//! when it cannot reach the table. Same posture as `fuz_app`.
//!
//! The checkout behind a pool write waits up to the emitter's own bound
//! ([`AuditEmitter::with_checkout_timeout`], default
//! [`fuz_db::DEFAULT_AUDIT_CHECKOUT_TIMEOUT`], 30 s) — longer than a request's
//! (`FUZ_DB_CHECKOUT_TIMEOUT_MS`, 5 s), so a pool saturated enough to shed
//! requests with a 503 does not also drop the failure rows recording them.
//! No spine handler awaits a pool write, so no response waits on this bound.
//! An in-transaction write ([`AuditEmitter::emit_in_tx`]) checks nothing out.

use std::fmt::Write as _;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use deadpool_postgres::{GenericClient, Pool};
use futures::FutureExt;
use futures::future::BoxFuture;
use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use tokio::task::JoinHandle;

use crate::audit_event_schema::AuditLogEvent;
use crate::audit_event_type::{
    AuditEventKind, AuditEventType, is_spine_audit_event_type_name, is_valid_audit_event_type_name,
};
use crate::audit_listener::{AuditListenerFn, AuditListenerId};
use crate::audit_log_queries::{audit_log_columns, decode_audit_log_row};
use crate::connection_closer::{ConnectionCloseTarget, ConnectionCloser};
use crate::credential_type::CredentialType;
use fuz_http::BackgroundWrites;
use fuz_http::{JsonrpcError, internal_error_with_source};

/// Outcome of an audit event. Wire-format string matches `fuz_app`
/// (`'success' | 'failure'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Success,
    Failure,
}

impl AuditOutcome {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

/// Input for [`AuditEmitter::emit`]. Mirrors `fuz_app`'s
/// `AuditLogInput`. Both constructors start at [`AuditOutcome::Success`], and
/// the outcome decides where [`route_audit_emit`] writes the row.
///
/// `event_type` is an [`AuditEventKind`]: a spine [`AuditEventType`]
/// ([`Self::for_event`]), or a consumer's own event by name
/// ([`Self::for_custom_event`]). The `audit_log.event_type` TEXT column
/// stores its wire string ([`AuditEventKind::as_str`]).
///
/// Build via the chainable setters rather than struct literals — most
/// emit sites only set a subset of fields and the literal form's run of
/// `None` rows is visual noise:
///
/// ```ignore
/// AuditLogInput::for_event(AuditEventType::TokenCreate)
///     .account(account_id)
///     .ip(client_ip)
///     .metadata(json!({ "token_id": ... }))
/// ```
#[derive(Debug, Clone)]
pub struct AuditLogInput {
    pub event_type: AuditEventKind,
    pub outcome: AuditOutcome,
    pub actor_id: Option<uuid::Uuid>,
    pub account_id: Option<uuid::Uuid>,
    pub target_account_id: Option<uuid::Uuid>,
    pub target_actor_id: Option<uuid::Uuid>,
    pub ip: Option<String>,
    pub metadata: Option<Value>,
}

impl AuditLogInput {
    /// Start a builder for `event_type`. Defaults outcome to
    /// [`AuditOutcome::Success`] — flip with [`Self::failure`] on
    /// denial paths.
    #[must_use]
    pub const fn for_event(event_type: AuditEventType) -> Self {
        Self {
            event_type: AuditEventKind::Spine(event_type),
            outcome: AuditOutcome::Success,
            actor_id: None,
            account_id: None,
            target_account_id: None,
            target_actor_id: None,
            ip: None,
            metadata: None,
        }
    }

    /// Start a builder for a consumer-defined custom audit event.
    ///
    /// The row is routed by its outcome, as a spine event's is
    /// ([`route_audit_emit`]), and revokes nothing. Defaults outcome to
    /// [`AuditOutcome::Success`] — flip with [`Self::failure`] on denial paths.
    ///
    /// # Panics
    ///
    /// When `name` is off the audit event-type grammar
    /// ([`is_valid_audit_event_type_name`]) —
    /// the name the `audit_log_find` filter accepts, so an off-grammar event
    /// could be written but never selected. Evaluated in `const` context the
    /// panic is a compile error. Twin of the TS startup refusal of an
    /// off-grammar `extra_events` key.
    ///
    /// Also when `name` is a spine [`AuditEventType`]'s wire string — the
    /// revocation guard and the `audit_log_find` filter would read the
    /// custom event as the spine's own (a custom `session_revoke_all` would
    /// fan out a revocation). Twin of the TS startup refusal of an
    /// `extra_events` key that shadows a built-in event type.
    #[must_use]
    pub const fn for_custom_event(name: &'static str) -> Self {
        assert!(
            is_valid_audit_event_type_name(name),
            "custom audit event name is off the audit event-type grammar (a letter, then letters, digits, `_`, `.`, `/` and `-`, at most 64 characters)"
        );
        assert!(
            !is_spine_audit_event_type_name(name),
            "custom audit event name collides with a spine audit event type"
        );
        Self {
            event_type: AuditEventKind::Custom { name },
            outcome: AuditOutcome::Success,
            actor_id: None,
            account_id: None,
            target_account_id: None,
            target_actor_id: None,
            ip: None,
            metadata: None,
        }
    }

    /// Override the outcome.
    #[must_use]
    pub const fn outcome(mut self, outcome: AuditOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    /// Set outcome to [`AuditOutcome::Failure`].
    #[must_use]
    pub const fn failure(self) -> Self {
        self.outcome(AuditOutcome::Failure)
    }

    /// Set the acting actor — the actor whose authority drove the event.
    #[must_use]
    pub const fn actor(mut self, actor_id: uuid::Uuid) -> Self {
        self.actor_id = Some(actor_id);
        self
    }

    /// Set the acting account.
    #[must_use]
    pub const fn account(mut self, account_id: uuid::Uuid) -> Self {
        self.account_id = Some(account_id);
        self
    }

    /// Set the target account — the account the event is about (admin
    /// revoke target, offer recipient, etc.).
    #[must_use]
    pub const fn target_account(mut self, target_account_id: uuid::Uuid) -> Self {
        self.target_account_id = Some(target_account_id);
        self
    }

    /// Set the target actor. Accepts `Option<Uuid>` because the typical
    /// shape is "actor-grain when targeted, account-grain (`None`)
    /// otherwise" — callers can thread `offer.to_actor_id` directly
    /// without a `match`.
    #[must_use]
    pub const fn target_actor(mut self, target_actor_id: Option<uuid::Uuid>) -> Self {
        self.target_actor_id = target_actor_id;
        self
    }

    /// Set the request's client IP — **for request-bound events only**.
    ///
    /// Takes `Option<String>` so a handler can pass `ctx.client_ip.clone()`
    /// directly. The `None` here means "this request has no resolved
    /// address", which records [`fuz_http::UNRESOLVED_CLIENT_IP`] rather than
    /// a `NULL` column: that literal is what the twin's `get_client_ip` yields
    /// when the trusted-proxy middleware resolves nothing, so the two spines
    /// write the same row — reachable only where the middleware isn't mounted
    /// (a bare router, an in-process harness), never in production.
    ///
    /// An event with **no request behind it** — a background sweep, a
    /// scheduled expiry — must not call this at all. The column then stays
    /// `NULL`, matching the twin's `ip: null` on the same events; calling it
    /// with `None` would instead claim a request whose address couldn't be
    /// resolved.
    #[must_use]
    pub fn ip(mut self, ip: Option<String>) -> Self {
        self.ip = Some(ip.unwrap_or_else(|| fuz_http::UNRESOLVED_CLIENT_IP.to_owned()));
        self
    }

    /// Set the JSON metadata payload.
    #[must_use]
    pub fn metadata(mut self, metadata: Value) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// The grant a `role_grant_create` or `role_grant_revoke` row names, for
/// [`role_grant_audit_metadata`].
#[derive(Debug, Clone, Copy)]
pub struct RoleGrantAuditGrant<'a> {
    pub role: &'a str,
    /// `None` only on a `role_grant_create` failure, which made no row.
    pub role_grant_id: Option<uuid::Uuid>,
    /// Paired with `scope_id`: both `None` for a global grant.
    pub scope_kind: Option<&'a str>,
    pub scope_id: Option<uuid::Uuid>,
}

/// The metadata of a `role_grant_create` or `role_grant_revoke` row.
///
/// Every such row carries the grant's `role`, its `role_grant_id` when it
/// has one, and its scope as `scope_kind` and `scope_id` (both `null` for a
/// global grant), so a reader of either event finds a scoped grant's kind
/// beside its id; then the site's own fields from `extra` (`reason`,
/// `cause_id`, `source_offer_id`, `self_service`).
///
/// A `null` in `extra` is left out, as the TS twin's `undefined` drops a
/// key. Twin of `fuz_app`'s `role_grant_audit_metadata`.
#[must_use]
pub fn role_grant_audit_metadata(grant: RoleGrantAuditGrant<'_>, extra: &[(&str, Value)]) -> Value {
    let mut metadata = serde_json::Map::new();
    metadata.insert("role".to_owned(), Value::String(grant.role.to_owned()));
    if let Some(id) = grant.role_grant_id {
        metadata.insert("role_grant_id".to_owned(), Value::String(id.to_string()));
    }
    metadata.insert(
        "scope_kind".to_owned(),
        grant
            .scope_kind
            .map_or(Value::Null, |kind| Value::String(kind.to_owned())),
    );
    metadata.insert(
        "scope_id".to_owned(),
        grant
            .scope_id
            .map_or(Value::Null, |id| Value::String(id.to_string())),
    );
    for (key, value) in extra {
        if !value.is_null() {
            metadata.insert((*key).to_owned(), value.clone());
        }
    }
    Value::Object(metadata)
}

/// Bound audit-emit capability.
///
/// Constructed once at startup with the consumer's [`Pool`], wrapped in
/// `Arc<AuditEmitter>`, then shared via composition into every handler
/// that emits audit rows. Listeners are registered after the rest of the
/// auth state is built (e.g. the revocation guard, which captures
/// the consumer's `Arc<ConnectionCloser>`), and a registration can be undone
/// through the [`AuditListenerId`] [`Self::add_listener`] returns.
pub struct AuditEmitter {
    pool: Pool,
    /// The bound on the checkout behind each pool write
    /// ([`Self::with_checkout_timeout`]).
    checkout_timeout: Duration,
    /// One entry per registration, in registration order — the id is what
    /// lets [`Self::remove_listener`] take out one registration of a
    /// listener registered twice.
    listeners: RwLock<Vec<(AuditListenerId, AuditListenerFn)>>,
    /// The closers [`crate::register_revocation_guard`] bound, which
    /// [`Self::emit_in_tx`] queues a revocation row's close on as well
    /// ([`AuditPostCommit::queue_close`]), so the close also runs when the
    /// commit step fails, where the listener fan-out is dropped.
    revocation_closers: RwLock<Vec<Arc<dyn ConnectionCloser>>>,
    /// The tracker this emitter's pool writes are spawned on — the server's
    /// one, which its backend owns and its [`crate::AuthGate`] holds too.
    background_writes: Arc<BackgroundWrites>,
}

impl std::fmt::Debug for AuditEmitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEmitter")
            .field("listener_count", &self.listeners.read().len())
            .field("checkout_timeout", &self.checkout_timeout)
            .finish_non_exhaustive()
    }
}

impl AuditEmitter {
    /// An emitter writing through `pool`, its pool writes spawned on
    /// `background_writes` — the server's tracker, which its backend owns
    /// (`fuz_actions::server::AppBackend::background_writes`), so the
    /// shutdown drain and `_testing_drain_effects` await them. A test passes
    /// `Arc::default()`.
    #[must_use]
    pub fn new(pool: Pool, background_writes: Arc<BackgroundWrites>) -> Self {
        Self {
            pool,
            checkout_timeout: fuz_db::DEFAULT_AUDIT_CHECKOUT_TIMEOUT,
            listeners: RwLock::new(Vec::new()),
            revocation_closers: RwLock::new(Vec::new()),
            background_writes,
        }
    }

    /// Bound the checkout behind each pool write by `timeout` instead of
    /// [`fuz_db::DEFAULT_AUDIT_CHECKOUT_TIMEOUT`] — the server passes
    /// `FUZ_DB_AUDIT_CHECKOUT_TIMEOUT_MS` (`fuz_http::BaseServerEnv::db_audit_checkout_timeout`).
    /// Twin of the TS `create_app_backend` option `db_audit_checkout_timeout_ms`.
    #[must_use]
    pub const fn with_checkout_timeout(mut self, timeout: Duration) -> Self {
        self.checkout_timeout = timeout;
        self
    }

    /// The bound on the checkout behind each pool write — the default, or the
    /// one [`Self::with_checkout_timeout`] set.
    #[must_use]
    pub const fn checkout_timeout(&self) -> Duration {
        self.checkout_timeout
    }

    /// The tracker this emitter was built over ([`Self::new`]), which every
    /// [`Self::emit`] pool write is spawned on.
    #[must_use]
    pub const fn background_writes(&self) -> &Arc<BackgroundWrites> {
        &self.background_writes
    }

    /// Bind `closer` as a revocation closer: every in-tx revocation row queues
    /// its close on it ([`Self::emit_in_tx`]). Called by
    /// [`crate::register_revocation_guard`] beside its listener.
    pub(crate) fn add_revocation_closer(&self, closer: Arc<dyn ConnectionCloser>) {
        self.revocation_closers.write().push(closer);
    }

    /// How many writes on [`Self::background_writes`] are in flight —
    /// spawned and not yet ended: this emitter's pool writes and anything
    /// else on the same tracker (a server's token touches, its bootstrap
    /// write, and the post-commit effect fan-outs of every dispatch built
    /// over this emitter).
    #[must_use]
    pub fn inflight_count(&self) -> usize {
        self.background_writes.inflight_count()
    }

    /// Await every detached write on [`Self::background_writes`] — each
    /// fire-and-forget [`Self::emit`] write in flight, and on a server's
    /// tracker its token touches and bootstrap write too, and the post-commit
    /// effect fan-outs of every dispatch built over this emitter.
    ///
    /// A listener or post-commit effect must never await this drain: it runs
    /// on a tracked task, where the drain returns at once, so it would wait
    /// for nothing.
    ///
    /// Waits until no tracked write is outstanding, so a write that starts
    /// while the drain is waiting (an emit from a post-commit effect) is
    /// awaited too; one that starts after the drain resolves is not. Once it
    /// resolves, a following `audit_log_find` observes every row whose `emit`
    /// ran before the drain was called. A tracked emit is the whole spawned
    /// task — the INSERT and the listener fan-out of the row it wrote — and it
    /// stops counting when that task ends however it ends: finished (a
    /// listener's panic is caught in [`Self::notify`]), unwound, or aborted.
    /// The [`Self::emit_in_tx`] row is not tracked — it commits with the
    /// caller's transaction — but its fan-out is, as part of the post-commit
    /// drain's task on a dispatch built over this emitter.
    ///
    /// The same wait as [`BackgroundWrites::drain`] on the tracker, which a
    /// server's shutdown (`fuz_actions::server::serve_until_shutdown`) and the
    /// `_testing_drain_effects` test action await directly. Twin of the TS
    /// `AuditEmitter.drain_inflight` in `fuz_app`, which also waits for zero
    /// rather than for a snapshot but covers neither the token touch nor
    /// post-commit effects: those are `RequestTracker`'s
    /// (`http/pending_effects.ts`).
    pub async fn drain_inflight(&self) {
        self.background_writes.drain().await;
    }

    /// Register an audit-event listener at the end of the chain.
    ///
    /// Listeners are invoked in registration order for every row an emit
    /// wrote and on every [`Self::notify`]. Returns the id of this
    /// registration, which [`Self::remove_listener`] takes to undo it. Each
    /// call is its own registration: the same listener registered twice
    /// fires twice, and each id removes only its own entry. A listener
    /// meant to live as long as the emitter can ignore the id.
    ///
    /// Twin of the TS `AuditEmitter.add_listener` in `fuz_app`, which
    /// returns a remover closure in place of the id.
    pub fn add_listener(&self, listener: AuditListenerFn) -> AuditListenerId {
        let id = AuditListenerId::next();
        self.listeners.write().push((id, listener));
        id
    }

    /// Unregister the listener registration `id` names.
    ///
    /// Returns whether a registration was removed: `false` when `id` was
    /// already removed or came from another emitter, so a second call is a
    /// no-op. The remaining listeners keep their order. A [`Self::notify`]
    /// already in progress still runs a listener removed during its fan-out
    /// — it runs a snapshot of the chain taken when it started — and the
    /// next one does not.
    ///
    /// Twin of calling the remover the TS `AuditEmitter.add_listener`
    /// returns.
    pub fn remove_listener(&self, id: AuditListenerId) -> bool {
        let mut listeners = self.listeners.write();
        let Some(index) = listeners.iter().position(|(entry_id, _)| *entry_id == id) else {
            return false;
        };
        listeners.remove(index);
        true
    }

    /// Count of registered listeners — introspection for tests and
    /// diagnostics. Twin of the TS `AuditEmitter.listener_count`.
    pub fn listener_count(&self) -> usize {
        self.listeners.read().len()
    }

    /// Spawn a fire-and-forget audit write via the captured pool.
    ///
    /// Pool-routed: the INSERT runs on a separate connection from the
    /// request transaction. The audit row lands even when the request
    /// rolls back — the right shape for attempt/failure audits whose
    /// forensic record should outlive a denied operation. For success
    /// audits that should be atomic with a state mutation, use
    /// [`Self::emit_in_tx`] instead. [`route_audit_emit`] picks between the
    /// two by the row's outcome.
    ///
    /// The write runs on a detached tokio task, counted in flight on
    /// [`Self::background_writes`] until it ends; no spine handler awaits
    /// the returned `JoinHandle<()>`, so the row never holds a response.
    /// Dropping the handle doesn't cancel the task, but the runtime shutting
    /// down does — mid-checkout or mid-INSERT, with nothing logged — so a
    /// server's shutdown drains the tracker, bounded, before it lets the
    /// runtime go. A reader that must see the row (a test) drains the same
    /// way ([`Self::drain_inflight`]).
    ///
    /// Twin of the TS `AuditEmitter.emit_pool` in `fuz_app`; the TS `emit` is
    /// [`route_audit_emit`].
    pub fn emit(self: &Arc<Self>, input: AuditLogInput) -> JoinHandle<()> {
        let emitter = Arc::clone(self);
        self.background_writes
            .spawn(async move { emitter.write_and_notify(input).await })
    }

    /// In-tx audit write — INSERT against the supplied `db` client.
    ///
    /// Atomic with the caller's transaction: when the request tx
    /// commits, the audit row commits with it; when it rolls back, the
    /// audit row rolls back too. Right shape for SUCCESS audits paired
    /// with a state mutation. Listener fan-out is queued via
    /// `post_commit` and runs **after** the request tx commits.
    ///
    /// A row that revokes ([`ConnectionCloseTarget::from_audit_event`]) also
    /// queues its close on each closer [`crate::register_revocation_guard`]
    /// bound, through [`AuditPostCommit::queue_close`]: the listener's close
    /// runs only after a commit, and the queued one runs as well when the
    /// commit step itself fails, when the revocation may have landed.
    ///
    /// For attempt/failure audits that should survive rollback, use
    /// [`Self::emit`] (pool-routed). [`route_audit_emit`] picks between the
    /// two by the row's outcome.
    ///
    /// # Errors
    ///
    /// Returns the underlying `tokio_postgres` error on INSERT failure.
    /// Callers decide whether to propagate (fails the handler, rolls
    /// the audit row back with the state) or log-and-swallow.
    pub async fn emit_in_tx<C>(
        self: &Arc<Self>,
        db: &C,
        input: AuditLogInput,
        post_commit: &dyn AuditPostCommit,
    ) -> Result<(), tokio_postgres::Error>
    where
        C: GenericClient + ?Sized,
    {
        let event_type_str = input.event_type.as_str();
        let row = insert_audit_row(db, &input).await?;
        let Some(event) = row else {
            tracing::warn!(
                event_type = event_type_str,
                "audit log insert returned no row"
            );
            return Ok(());
        };
        // the fan-out first, then the close: the drain starts them in queue
        // order, so the row reaches the streams before the close ends them
        let target = ConnectionCloseTarget::from_audit_event(&event);
        let emitter = Arc::clone(self);
        let event = Arc::new(event);
        post_commit.queue_notify(Box::new(move || {
            Box::pin(async move { emitter.notify(event).await })
        }));
        if let Some(target) = target {
            for closer in self.revocation_closers.read().iter() {
                post_commit.queue_close(closer, target.clone());
            }
        }
        Ok(())
    }

    async fn write_and_notify(&self, input: AuditLogInput) {
        let event_type_str = input.event_type.as_str();
        let client = match self
            .pool
            .timeout_get(&fuz_db::checkout_timeouts(self.checkout_timeout))
            .await
        {
            Ok(c) => c,
            Err(e) => {
                log_dropped_row(&input, &e);
                return;
            }
        };

        match insert_audit_row(&client, &input).await {
            Ok(Some(event)) => self.notify(Arc::new(event)).await,
            Ok(None) => tracing::warn!(
                event_type = event_type_str,
                "audit log insert returned no row"
            ),
            Err(e) => log_dropped_row(&input, &e),
        }
    }

    /// Fan out an audit row to every listener on the chain concurrently.
    ///
    /// Runs a snapshot of the chain taken on entry: a listener registered
    /// during the fan-out first hears the next event, and one removed during
    /// it still hears this one. Each listener is called in registration
    /// order, and the futures they return run concurrently via
    /// `futures::future::join_all`, so a slow listener (stalled SSE client,
    /// network-bound webhook) doesn't block the others for the same event.
    /// The boxed-future signature exists precisely so listeners CAN run
    /// concurrently; this implementation honors that.
    ///
    /// # Isolation
    ///
    /// A listener's panic stays its own: each is isolated, as the TS twin's
    /// `notify` runs each listener in its own `try`. A listener that panics —
    /// when called, or while its future is polled — is logged at `error`
    /// (`audit log listener failed`, naming the listener's id and the panic's
    /// message) and the rest of the chain still hears the event: the later
    /// listeners are still called, and the other futures run to their end.
    /// The panic hook's own message still reaches stderr. The catch needs an
    /// unwinding panic: under `panic = "abort"` — this workspace's release
    /// profile, which its CLIs, daemon, and test stubs build with — any
    /// panic ends the process before a catch runs. The consumer workspaces
    /// that build spine servers set `panic = "unwind"`, where the isolation
    /// holds.
    pub async fn notify(&self, event: Arc<AuditLogEvent>) {
        // clone the chain and release the lock before calling out, so a
        // listener can add or remove listeners without deadlocking
        let listeners = self.listeners.read().clone();
        // every listener called, in order, before any future is polled;
        // `AssertUnwindSafe`: after a panic nothing here touches the listener
        // or its future again; state it shares with others (behind a lock
        // that doesn't poison) may be left mid-update, as a panic on any
        // task could already leave it
        let futures: Vec<_> = listeners
            .into_iter()
            .filter_map(|(id, listener)| {
                match std::panic::catch_unwind(AssertUnwindSafe(|| listener(Arc::clone(&event)))) {
                    Ok(future) => Some(async move {
                        if let Err(panic) = AssertUnwindSafe(future).catch_unwind().await {
                            log_listener_panic(id, &*panic);
                        }
                    }),
                    Err(panic) => {
                        log_listener_panic(id, &*panic);
                        None
                    }
                }
            })
            .collect();
        futures::future::join_all(futures).await;
    }
}

/// Log a listener's caught panic (the TS twin: `Audit log listener failed:`).
fn log_listener_panic(id: AuditListenerId, panic: &(dyn std::any::Any + Send)) {
    tracing::error!(
        listener = ?id,
        panic = fuz_http::panic_message(panic),
        "audit log listener failed"
    );
}

/// Routing-aware audit emit shared by every action-context type.
///
/// Dispatches on `input.outcome` alone: a [`Failure`](AuditOutcome::Failure)
/// spawns a fire-and-forget pool write (survives rollback); a
/// [`Success`](AuditOutcome::Success) INSERTs against `db` in the request
/// transaction and queues listener fan-out on `post_commit` for the post-commit
/// drain. The rule holds for every emit site, auth or domain, and for a
/// consumer's custom events. Twin of the `emit` of `fuz_app`'s `AuditEmitter`,
/// which refuses a success row when no transaction is open. Nothing here
/// checks that, so `db` must be the transaction of the change.
///
/// `fuz_actions::ActionContext` (passing its `PostCommitEffects`) and
/// [`AuthenticatedActionContext`](crate::AuthenticatedActionContext) (passing its
/// `&dyn AuditPostCommit`) both delegate here, so the security-consequential
/// which-rows-survive-rollback decision lives in exactly one place.
///
/// # Errors
///
/// A failure row always returns `Ok(())`. A success row surfaces a
/// [`JsonrpcError`] on INSERT failure — propagate via `?` so the handler rolls
/// the audit row back together with the state.
pub async fn route_audit_emit<C>(
    audit: &Arc<AuditEmitter>,
    post_commit: &dyn AuditPostCommit,
    db: &C,
    input: AuditLogInput,
) -> Result<(), JsonrpcError>
where
    C: GenericClient + ?Sized,
{
    match input.outcome {
        AuditOutcome::Failure => {
            audit.emit(input);
            Ok(())
        }
        AuditOutcome::Success => audit
            .emit_in_tx(db, input, post_commit)
            .await
            .map_err(|e| internal_error_with_source("audit emit failed", &e)),
    }
}

/// Write a REST handler's failure row: spawned on the pool, never awaited, so
/// it never holds the refusal.
///
/// For the handlers that hold no client to pass [`route_audit_emit`] — login,
/// password, bootstrap, signup refuse after their connection is back in the
/// pool or their transaction rolled back. The write is the one
/// [`route_audit_emit`] makes of a failure row; a success row passed here fails
/// the assertion in debug builds.
pub(crate) fn emit_failure_row(audit: &Arc<AuditEmitter>, input: AuditLogInput) {
    debug_assert_eq!(input.outcome, AuditOutcome::Failure);
    drop(audit.emit(input));
}

/// Build a `metadata.credential_type` JSON value for credential-gated
/// audit events. Returns `Value::Null` when no credential was resolved.
#[must_use]
pub fn credential_type_value(credential_type: Option<CredentialType>) -> Value {
    credential_type
        .map(CredentialType::name)
        .map_or(Value::Null, |s| Value::String(s.to_owned()))
}

// -- In-tx routing primitives -----------------------------------------------

/// Boxed post-commit notify closure: `FnOnce() -> BoxFuture<()>`.
///
/// The shape (a `FnOnce` returning a future) lets the closure own the
/// `Arc<AuditEmitter>` + `Arc<AuditLogEvent>` clones inline — no
/// borrowing the dispatcher frame, no extra allocation past the box
/// itself.
pub type AuditNotifyFn = Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send + 'static>;

/// Post-commit hook for [`AuditEmitter::emit_in_tx`].
///
/// The in-tx INSERT lands in the request transaction. Listener fan-out
/// must happen **after** the request tx commits, or listeners (SSE
/// pushers, WS broadcasters) would surface events that may yet be
/// rolled back. This trait is the bridge between the audit emitter
/// (in `fuz_auth`) and the post-commit drain queue (in `fuz_actions`'s
/// `PostCommitEffects`).
///
/// `fuz_actions::PostCommitEffects` implements this trait so the action
/// dispatcher's drain owns the timing. Code that owns its own transaction
/// (a background sweep) passes [`CollectingAuditPostCommit`] and drains it
/// after commit; [`NoopAuditPostCommit`] is for callers that want no fan-out
/// at all (CLI tooling, REPL probes) — the audit row still lands, but no
/// listener fires.
///
/// Two lanes: notify closures run iff the transaction commits; revocation
/// closes ([`Self::queue_close`]) run on a commit too, and also when the commit
/// step itself fails — refused, or its answer lost — since the revocation may
/// have landed. A handler error, a statement error, or a commit that was never
/// sent closes nothing. A close queued as a raw notify closure is not covered:
/// queue it through [`crate::queue_connection_close`].
///
/// **Object-safe** — consumed as `&dyn AuditPostCommit` by
/// [`AuditEmitter::emit_in_tx`] and
/// [`crate::AuthenticatedActionContext`]. Sync methods (no async on
/// this trait).
pub trait AuditPostCommit: Send + Sync {
    /// Queue a notify closure to run after the request tx commits.
    fn queue_notify(&self, notify: AuditNotifyFn);

    /// Queue a revocation close of `target` on `closer`, run after the request
    /// tx commits and also when its commit step fails.
    fn queue_close(&self, closer: &Arc<dyn ConnectionCloser>, target: ConnectionCloseTarget);
}

/// No-op post-commit hook — drops every queued closure unrun.
///
/// Use only when there's genuinely no post-commit drain available
/// (CLI tooling, REPL probes — a sweep that owns its transaction uses
/// [`CollectingAuditPostCommit`]). The in-tx INSERT still lands; what's
/// skipped is everything queued for after the commit — the audit listener
/// fan-out **and** the handlers' own socket closes
/// ([`crate::queue_connection_close`]), so a revocation run with this hook
/// leaves live sockets open. For action-dispatcher contexts,
/// `fuz_actions::PostCommitEffects` is the right implementation.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopAuditPostCommit;

impl AuditPostCommit for NoopAuditPostCommit {
    fn queue_notify(&self, _notify: AuditNotifyFn) {}
    fn queue_close(&self, _closer: &Arc<dyn ConnectionCloser>, _target: ConnectionCloseTarget) {}
}

/// Post-commit hook that collects queued closures until the caller drains
/// them after its own commit.
///
/// For code that owns its transaction outside the action dispatcher — a
/// background sweep ([`crate::auth_cleanup::cleanup_expired_role_grant_offers`])
/// or a maintenance job — and still wants the listener fan-out
/// [`NoopAuditPostCommit`] drops: pass it to [`AuditEmitter::emit_in_tx`],
/// commit, then [`Self::drain`]. On a rollback, drop it undrained — nothing
/// fans out for rows that never landed. `fuz_actions::PostCommitEffects` is
/// the dispatcher's equivalent; `fuz_auth` sits below `fuz_actions`, so this
/// is the one an auth-layer caller can name.
///
/// A handler that owns its transaction closes for itself when its commit step
/// fails (`/password`, `/logout`); [`Self::drain`] runs the queued closes only
/// after a commit.
#[derive(Default)]
pub struct CollectingAuditPostCommit {
    queued: Mutex<Vec<Collected>>,
}

/// One entry of [`CollectingAuditPostCommit`]'s queue.
enum Collected {
    Notify(AuditNotifyFn),
    Close(Arc<dyn ConnectionCloser>, ConnectionCloseTarget),
}

impl std::fmt::Debug for CollectingAuditPostCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CollectingAuditPostCommit")
            .field("queued", &self.queued.lock().len())
            .finish()
    }
}

impl CollectingAuditPostCommit {
    /// Run every queued closure and close, in queue order, and empty the
    /// queue. Call only after the transaction they were queued against
    /// commits.
    pub async fn drain(&self) {
        let queued = std::mem::take(&mut *self.queued.lock());
        for entry in queued {
            match entry {
                Collected::Notify(notify) => notify().await,
                Collected::Close(closer, target) => {
                    closer.close_connections(&target);
                }
            }
        }
    }
}

impl AuditPostCommit for CollectingAuditPostCommit {
    fn queue_notify(&self, notify: AuditNotifyFn) {
        self.queued.lock().push(Collected::Notify(notify));
    }

    /// Skips a close already queued on the same closer for an equal target.
    fn queue_close(&self, closer: &Arc<dyn ConnectionCloser>, target: ConnectionCloseTarget) {
        let mut queued = self.queued.lock();
        let dup = queued.iter().any(|entry| {
            matches!(entry, Collected::Close(c, t) if Arc::ptr_eq(c, closer) && *t == target)
        });
        if !dup {
            queued.push(Collected::Close(Arc::clone(closer), target));
        }
    }
}

/// The whole row a dropped pool write would have inserted, as one JSON
/// object: `event_type`, `outcome`, the four id columns, `ip`, `metadata`.
///
/// Nothing is masked. No spine event's metadata carries a secret — it records
/// ids, names, and reasons, never a credential. A consumer's custom event
/// ([`AuditLogInput::for_custom_event`]) is logged whole, so keep secrets out
/// of audit metadata (they would land in `audit_log` too). The TS twin masks a
/// metadata field its event schema marks `sensitivity: 'secret'`; no builtin
/// event declares one, so both twins log the same builtin row.
#[must_use]
pub fn dropped_row_json(input: &AuditLogInput) -> Value {
    serde_json::json!({
        "event_type": input.event_type.as_str(),
        "outcome": input.outcome.as_str(),
        "actor_id": input.actor_id,
        "account_id": input.account_id,
        "target_account_id": input.target_account_id,
        "target_actor_id": input.target_actor_id,
        "ip": input.ip,
        "metadata": input.metadata,
    })
}

/// Log a dropped pool write: one `error` line carrying the whole row
/// ([`dropped_row_json`]) and the cause. Twin of the TS emitter's
/// `audit row dropped` line. A character in the row that doesn't print is
/// written as JSON's `\uXXXX`, so the line still holds the row as JSON.
fn log_dropped_row(input: &AuditLogInput, error: &(dyn std::error::Error + 'static)) {
    tracing::error!(
        row = %printable_json(&dropped_row_json(input)),
        error = %fuz_sys::cli::format_error_chain(error),
        "audit row dropped",
    );
}

/// `value` as JSON text with every character that doesn't print escaped, which
/// `serde_json` does for the C0 controls alone.
fn printable_json(value: &Value) -> String {
    let json = value.to_string();
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        // compact JSON has such a character only inside a string
        if fuz_sys::text::needs_escape(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Shared INSERT path used by both pool-routed and in-tx audit emits.
///
/// Generic over `GenericClient` so the same SQL/row-extraction body
/// services both `&Object` (pool) and `&Transaction` (in-tx). Keeping
/// one helper means schema changes (column additions, JSONB encoding
/// flips) edit one site, not two.
///
/// Returns `Ok(None)` only when the INSERT-RETURNING produces zero
/// rows — a server-side anomaly, never expected. Callers translate to
/// a `warn` log.
async fn insert_audit_row<C>(
    client: &C,
    input: &AuditLogInput,
) -> Result<Option<AuditLogEvent>, tokio_postgres::Error>
where
    C: GenericClient + ?Sized,
{
    let outcome = input.outcome.as_str();
    let event_type_str = input.event_type.as_str();
    let metadata_json = input.metadata.as_ref().map(Value::to_string);

    // `metadata::text::jsonb` round-trips through SQL as TEXT, so we
    // don't need `tokio-postgres`'s `with-serde_json-1` feature.
    // `audit_log_columns` plays the same trick on the `RETURNING
    // metadata::text` read.
    let sql = format!(
        "INSERT INTO audit_log
           (event_type, outcome, actor_id, account_id,
            target_account_id, target_actor_id, ip, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb)
         RETURNING {columns}",
        columns = audit_log_columns("audit_log"),
    );
    let row = client
        .query_opt(
            &sql,
            &[
                &event_type_str,
                &outcome,
                &input.actor_id,
                &input.account_id,
                &input.target_account_id,
                &input.target_actor_id,
                &input.ip,
                &metadata_json,
            ],
        )
        .await?;

    Ok(row.as_ref().map(decode_audit_log_row))
}

#[cfg(test)]
mod tests {
    use super::{
        AuditLogInput, AuditOutcome, RoleGrantAuditGrant, printable_json, role_grant_audit_metadata,
    };
    use crate::audit_event_type::AuditEventType;

    /// The dropped-row line's JSON parses back to the row and shows no
    /// character that doesn't print, one past the BMP included.
    #[test]
    fn printable_json_escapes_what_does_not_print() {
        let value = serde_json::json!({"label": "a\u{7f}\u{9b}2J\u{202e}\u{e0041}\n\"\\é", "n": 1});
        let line = printable_json(&value);
        assert!(!line.chars().any(fuz_sys::text::needs_escape), "{line:?}");
        assert!(
            line.contains(r"a\u007f\u009b2J\u202e\udb40\udc41"),
            "{line}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).expect("still JSON"),
            value
        );
    }

    /// A scoped grant names its kind beside its id; a global one carries both
    /// as `null`; a create failure has no `role_grant_id`; a `null` extra is
    /// left out, the TS twin's `undefined`.
    #[test]
    fn role_grant_audit_metadata_carries_the_scope_and_the_extras() {
        let id = uuid::Uuid::from_u128(1);
        let scope = uuid::Uuid::from_u128(2);
        assert_eq!(
            role_grant_audit_metadata(
                RoleGrantAuditGrant {
                    role: "member",
                    role_grant_id: Some(id),
                    scope_kind: Some("club"),
                    scope_id: Some(scope),
                },
                &[
                    ("reason", "left".into()),
                    ("cause_id", serde_json::Value::Null)
                ],
            ),
            serde_json::json!({
                "role": "member",
                "role_grant_id": id.to_string(),
                "scope_kind": "club",
                "scope_id": scope.to_string(),
                "reason": "left",
            })
        );
        assert_eq!(
            role_grant_audit_metadata(
                RoleGrantAuditGrant {
                    role: "admin",
                    role_grant_id: None,
                    scope_kind: None,
                    scope_id: None,
                },
                &[],
            ),
            serde_json::json!({"role": "admin", "scope_kind": null, "scope_id": null})
        );
    }

    #[test]
    fn an_unset_ip_leaves_the_column_null() {
        let input = AuditLogInput::for_event(AuditEventType::Login);
        assert_eq!(input.ip, None);
    }

    #[test]
    fn for_event_defaults_to_a_success_outcome() {
        let input = AuditLogInput::for_event(AuditEventType::Login);
        assert_eq!(input.outcome, AuditOutcome::Success);
    }

    #[test]
    fn a_resolved_ip_is_recorded_verbatim() {
        let input =
            AuditLogInput::for_event(AuditEventType::Login).ip(Some("198.51.100.9".to_owned()));
        assert_eq!(input.ip.as_deref(), Some("198.51.100.9"));
    }

    #[test]
    fn an_unresolved_ip_records_the_sentinel() {
        let input = AuditLogInput::for_event(AuditEventType::Login).ip(None);
        assert_eq!(input.ip.as_deref(), Some(fuz_http::UNRESOLVED_CLIENT_IP));
    }

    #[test]
    fn for_custom_event_accepts_an_on_grammar_name() {
        const INPUT: AuditLogInput = AuditLogInput::for_custom_event("app.classroom_create");
        assert_eq!(INPUT.event_type.as_str(), "app.classroom_create");
        assert_eq!(INPUT.outcome, AuditOutcome::Success);
    }

    /// An off-grammar name is refused at construction: the `audit_log_find`
    /// filter could never select the event it would write.
    #[test]
    #[should_panic(expected = "off the audit event-type grammar")]
    fn for_custom_event_panics_on_an_off_grammar_name() {
        let _ = AuditLogInput::for_custom_event(std::hint::black_box("classroom create"));
    }

    /// A name past the shared cap is refused at construction, as the
    /// `audit_log_find` filter refuses it.
    #[test]
    #[should_panic(expected = "at most 64 characters")]
    fn for_custom_event_panics_on_a_name_past_the_cap() {
        let _ = AuditLogInput::for_custom_event(std::hint::black_box(
            "a_name_of_sixty_five_characters_which_is_one_past_the_cap_xxxxxxx",
        ));
    }

    /// A spine event type's wire string is refused at construction: the
    /// revocation guard and the `audit_log_find` filter would read the
    /// custom event as the spine's own.
    #[test]
    #[should_panic(expected = "collides with a spine audit event type")]
    fn for_custom_event_panics_on_a_spine_event_name() {
        let _ = AuditLogInput::for_custom_event(std::hint::black_box("session_revoke_all"));
    }
}

/// The listener chain: registration, removal, and the snapshot `notify` runs.
/// No database — the pool builds lazily and `notify` never touches it.
#[cfg(test)]
mod listener_tests {
    use std::sync::{Arc, OnceLock, Weak};

    use parking_lot::Mutex;

    use super::AuditEmitter;
    use crate::audit_event_schema::AuditLogEvent;
    use crate::audit_listener::{AuditListenerFn, AuditListenerId};

    type Calls = Arc<Mutex<Vec<&'static str>>>;

    fn emitter() -> Arc<AuditEmitter> {
        let pool = fuz_db::create_pool(
            "postgres://u:p@localhost:5432/unused",
            &fuz_db::PoolOptions::default(),
        )
        .expect("a lazily-built pool needs no server");
        Arc::new(AuditEmitter::new(pool, Arc::default()))
    }

    fn event() -> Arc<AuditLogEvent> {
        Arc::new(AuditLogEvent {
            id: uuid::Uuid::nil(),
            seq: 1,
            event_type: "login".to_owned(),
            outcome: "success".to_owned(),
            actor_id: None,
            account_id: None,
            target_account_id: None,
            target_actor_id: None,
            ip: None,
            created_at: "2026-01-01T00:00:00.000Z".to_owned(),
            metadata: None,
        })
    }

    /// A listener that records `label` when called.
    fn recording(calls: &Calls, label: &'static str) -> AuditListenerFn {
        let calls = Arc::clone(calls);
        Arc::new(move |_event| {
            calls.lock().push(label);
            Box::pin(async {})
        })
    }

    async fn notify_and_take(emitter: &AuditEmitter, calls: &Calls) -> Vec<&'static str> {
        emitter.notify(event()).await;
        std::mem::take(&mut *calls.lock())
    }

    /// A listener that panics when called, or, after one yield, while its
    /// future is polled.
    fn panicking(on_poll: bool) -> AuditListenerFn {
        Arc::new(move |_event| {
            assert!(on_poll, "intentional listener call panic");
            Box::pin(async {
                tokio::task::yield_now().await;
                panic!("intentional listener poll panic");
            })
        })
    }

    /// A listener that records `label` once its future has run past a yield
    /// — still pending when a sibling's first poll ends.
    fn finishing(calls: &Calls, label: &'static str) -> AuditListenerFn {
        let calls = Arc::clone(calls);
        Arc::new(move |_event| {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
                calls.lock().push(label);
            })
        })
    }

    /// A first listener that panics, when called or while polled, is logged
    /// naming it, and the later listener is still called and runs to its end
    /// (the TS twin's per-listener `try`).
    #[tokio::test]
    async fn a_panicking_listener_leaves_its_siblings_running() {
        for on_poll in [false, true] {
            let emitter = emitter();
            let calls = Calls::default();
            let panicking_id = emitter.add_listener(panicking(on_poll));
            emitter.add_listener(finishing(&calls, "done"));
            let log = fuz_testing::LogCapture::start();
            assert_eq!(
                notify_and_take(&emitter, &calls).await,
                ["done"],
                "on_poll: {on_poll}"
            );
            let errors = log.at(tracing::Level::ERROR);
            assert_eq!(errors.len(), 1, "on_poll: {on_poll}: {errors:#?}");
            assert_eq!(errors[0].message, "audit log listener failed");
            assert_eq!(
                errors[0].field("listener"),
                Some(format!("{panicking_id:?}").as_str())
            );
            let expected = if on_poll {
                "intentional listener poll panic"
            } else {
                "intentional listener call panic"
            };
            assert_eq!(errors[0].field("panic"), Some(expected), "{errors:#?}");
        }
    }

    #[tokio::test]
    async fn listeners_are_called_in_registration_order() {
        let emitter = emitter();
        let calls = Calls::default();
        emitter.add_listener(recording(&calls, "a"));
        emitter.add_listener(recording(&calls, "b"));
        emitter.add_listener(recording(&calls, "c"));
        assert_eq!(notify_and_take(&emitter, &calls).await, ["a", "b", "c"]);
    }

    #[tokio::test]
    async fn a_removed_listener_stops_hearing_and_the_rest_keep_their_order() {
        let emitter = emitter();
        let calls = Calls::default();
        emitter.add_listener(recording(&calls, "a"));
        let b = emitter.add_listener(recording(&calls, "b"));
        emitter.add_listener(recording(&calls, "c"));
        assert!(emitter.remove_listener(b));
        assert_eq!(emitter.listener_count(), 2);
        assert_eq!(notify_and_take(&emitter, &calls).await, ["a", "c"]);
    }

    #[tokio::test]
    async fn removing_twice_is_a_no_op() {
        let emitter = emitter();
        let calls = Calls::default();
        let a = emitter.add_listener(recording(&calls, "a"));
        emitter.add_listener(recording(&calls, "b"));
        assert!(emitter.remove_listener(a));
        assert!(
            !emitter.remove_listener(a),
            "a second removal removes nothing"
        );
        assert_eq!(emitter.listener_count(), 1);
        assert_eq!(notify_and_take(&emitter, &calls).await, ["b"]);
    }

    #[tokio::test]
    async fn each_registration_of_one_listener_is_its_own() {
        let emitter = emitter();
        let calls = Calls::default();
        let listener = recording(&calls, "dup");
        let first = emitter.add_listener(Arc::clone(&listener));
        emitter.add_listener(recording(&calls, "between"));
        let second = emitter.add_listener(listener);
        assert_ne!(first, second);
        assert_eq!(
            notify_and_take(&emitter, &calls).await,
            ["dup", "between", "dup"],
            "a listener registered twice fires twice",
        );
        assert!(emitter.remove_listener(first));
        assert_eq!(
            notify_and_take(&emitter, &calls).await,
            ["between", "dup"],
            "removing one registration leaves the other in place",
        );
    }

    #[tokio::test]
    async fn an_id_from_another_emitter_removes_nothing() {
        let issuer = emitter();
        let other = emitter();
        let calls = Calls::default();
        let foreign = issuer.add_listener(recording(&calls, "issuer"));
        other.add_listener(recording(&calls, "other"));
        assert!(!other.remove_listener(foreign));
        assert_eq!(notify_and_take(&other, &calls).await, ["other"]);
    }

    #[tokio::test]
    async fn a_notify_in_progress_runs_the_chain_it_started_with() {
        let emitter = emitter();
        let calls = Calls::default();
        let doomed_id: Arc<OnceLock<AuditListenerId>> = Arc::default();
        // `a` removes `doomed` and registers `late` mid-fan-out; weak, so the
        // emitter isn't kept alive by its own listener
        let weak: Weak<AuditEmitter> = Arc::downgrade(&emitter);
        let late = recording(&calls, "late");
        let a: AuditListenerFn = {
            let calls = Arc::clone(&calls);
            let doomed_id = Arc::clone(&doomed_id);
            Arc::new(move |_event| {
                calls.lock().push("a");
                if let (Some(emitter), Some(id)) = (weak.upgrade(), doomed_id.get())
                    && emitter.remove_listener(*id)
                {
                    emitter.add_listener(Arc::clone(&late));
                }
                Box::pin(async {})
            })
        };
        emitter.add_listener(a);
        let doomed = emitter.add_listener(recording(&calls, "doomed"));
        doomed_id.set(doomed).expect("set once");
        assert_eq!(
            notify_and_take(&emitter, &calls).await,
            ["a", "doomed"],
            "the in-progress event reaches the removed listener, not the new one",
        );
        assert_eq!(
            notify_and_take(&emitter, &calls).await,
            ["a", "late"],
            "the next event follows the changed chain",
        );
    }
}

/// The in-flight count behind [`AuditEmitter::drain_inflight`] settles when a
/// tracked write's task never reaches the end of its body. No database: the
/// task is aborted before it first runs, so the lazily built pool is never
/// used. The listener-panic case needs a written row, so it lives in the
/// Postgres suite `tests/audit_drain.rs`.
#[cfg(test)]
mod drain_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{AuditEmitter, AuditLogInput};
    use crate::audit_event_type::AuditEventType;

    #[tokio::test]
    async fn an_aborted_write_still_settles_the_drain() {
        let pool = fuz_db::create_pool(
            "postgres://u:p@localhost:5432/unused",
            &fuz_db::PoolOptions::default(),
        )
        .expect("a lazily-built pool needs no server");
        let emitter = Arc::new(AuditEmitter::new(pool, Arc::default()));
        // the current-thread test runtime doesn't run the task until this
        // test yields, so the abort lands before its first poll
        let handle = emitter.emit(AuditLogInput::for_event(AuditEventType::Login));
        handle.abort();
        assert!(
            handle.await.is_err_and(|e| e.is_cancelled()),
            "the write was cancelled before it ran"
        );
        tokio::time::timeout(Duration::from_secs(5), emitter.drain_inflight())
            .await
            .expect("drain_inflight resolves once the aborted write's task is gone");
    }
}
