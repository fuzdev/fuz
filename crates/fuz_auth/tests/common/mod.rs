//! Shared test setup for `fuz_auth`'s PG-backed integration tests.
//!
//! Lives under `tests/common/` so Cargo doesn't compile it as its own
//! test binary — each PG-backed integration test file includes it via
//! `mod common;` and pulls the helpers it needs.
//!
//! Helpers here cover:
//! - The fresh database every DB test opens ([`fresh_db`], and
//!   [`fresh_postgres_db`] for a Postgres-only test), thin calls into the
//!   shared `fuz_testing::fresh_test_db`.
//! - Account / actor / audit-row seeding shared across the PG-backed
//!   integration-test files ([`seed_admin`], [`seed_account`],
//!   [`seed_audit_log_row`], [`seed_role_grant_direct`]), over the spine-wide
//!   `fuz_testing::seed_account_actor` the suites also call directly.
//! - The [`AuthenticatedActionContext`] construction triad
//!   ([`build_audit`], [`closer`], [`ctx`]) for tests that dispatch
//!   through `AdminActionSpecs`.
//! - [`budgeted_pool`], the fault for a checkout made after the credential
//!   walk's own.
//!
//! The lock-race kit the race suites share (`in_tx!`, `race!`, and the
//! lock-wait observers) is `fuz_testing`'s.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;

use fuz_auth::request_context::RequestActorContext;
use fuz_auth::{
    AUTH_MIGRATIONS, AccountRow, ActorRow, AuditEmitter, AuthenticatedActionContext,
    CollectingAuditPostCommit, ConnectionCloser, CredentialType, GrantPath, NoopAuditPostCommit,
    NoopConnectionCloser, NoopNotificationSender, NotificationSender, OfferCreateAuthorize,
    OfferCreateAuthorizeInput, OfferGrantorCheck, RoleRegistry, RoleSpec, ScopeExists,
    ScopeKindRegistry, ScopeKindSpec,
};
use fuz_db::{ActionDb, Pool};
use fuz_http::JsonrpcError;
use fuz_testing::{TestDb, TestEngine, TestingDbOptions, seed_account_actor};
use serde_json::Value;

/// This suite's database: the auth chain, no scratch DDL.
const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_auth",
    migrations: &[AUTH_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

/// Dispatch an admin action with the builtin-only [`fuz_auth::RoleRegistry`].
///
/// The thin test seam over `AdminActionSpecs::dispatch` so the registry param
/// (added for registry-driven grantability) doesn't thread through every
/// callsite — these suites exercise the builtin roles, where the default
/// registry is exactly right.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn admin_dispatch(
    method: &str,
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
) -> Result<Value, JsonrpcError> {
    fuz_auth::admin_action_specs::AdminActionSpecs::dispatch(
        method,
        params.clone(),
        ctx,
        db,
        &RoleRegistry::default(),
        None,
    )
    .await
}

/// Walk a keyset-paged admin list (`fuz_db::list_page`) to its end, `limit`
/// rows a page, returning every item in the order the pages gave them.
/// Fails past `max_pages`, so a cursor that never ends fails the test.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn admin_list_walk(
    method: &str,
    limit: usize,
    max_pages: usize,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
) -> Vec<Value> {
    let mut seen = Vec::new();
    let mut cursor = Value::Null;
    for _ in 0..max_pages {
        let page = admin_dispatch(
            method,
            &serde_json::json!({"limit": limit, "cursor": cursor}),
            ctx,
            db,
        )
        .await
        .expect("a list page");
        let items = page["items"].as_array().expect("items array");
        assert!(items.len() <= limit, "{method}: a page holds at most limit");
        seen.extend(items.iter().cloned());
        cursor = page["next_cursor"].clone();
        if cursor.is_null() {
            return seen;
        }
    }
    unreachable_walk(method, limit, max_pages)
}

#[track_caller]
#[expect(clippy::panic, reason = "a test helper's failure")]
fn unreachable_walk(method: &str, limit: usize, max_pages: usize) -> Vec<Value> {
    panic!("{method}: the walk at limit {limit} didn't end in {max_pages} pages")
}

/// The `data.reason` an error carries, if any.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn error_reason(err: &JsonrpcError) -> Option<&str> {
    err.data
        .as_ref()
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str)
}

/// A fresh database with the auth chain, ready for the test body's own
/// fixture seeding.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn fresh_db() -> TestDb {
    DB.open().await
}

/// [`fresh_db`] on PostgreSQL alone, for a test of what only PostgreSQL has.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn fresh_postgres_db() -> TestDb {
    DB.postgres_only().open().await
}

/// Seed an admin (`account` + `actor`) and return a `RequestActorContext`
/// usable as `AuthenticatedActionContext::auth`.
///
/// Tests bypass the action-auth gates and dispatch directly, so the seeded
/// `role_grant` row is omitted — `AdminActionSpecs::dispatch` doesn't
/// re-check role grants. The fixture is just here so `auth.account.id`
/// / `auth.actor.id` line up with real DB rows for audit-emit FKs.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn seed_admin(pool: &Pool) -> RequestActorContext {
    seed_actor_context(pool, "admin_keeper").await
}

/// Seed an `account` + `actor` pair and return a `RequestActorContext`
/// bound to them.
///
/// [`seed_admin`]'s participant-shaped sibling — same two rows, but the
/// username is the caller's and no admin framing is implied. Lifecycle
/// suites need one context per *side* of a flow (the grantor retracts, the
/// recipient declines), so both sides come from here.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn seed_actor_context(pool: &Pool, username: &str) -> RequestActorContext {
    let (account_id, actor_id) = seed_account_actor(pool, username).await;
    RequestActorContext {
        account: AccountRow {
            id: account_id,
            username: username.to_owned(),
        },
        actor: ActorRow {
            id: actor_id,
            account_id,
            name: username.to_owned(),
        },
        role_grants: Vec::new(),
    }
}

/// Seed a plain account (no actor) with a given username and optional
/// email. Returns the account id.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn seed_account(pool: &Pool, username: &str, email: Option<&str>) -> uuid::Uuid {
    let client = pool.get().await.expect("pool.get");
    let row = client
        .query_one(
            "INSERT INTO account (username, password_hash, email)
             VALUES ($1, 'x', $2) RETURNING id",
            &[&username, &email],
        )
        .await
        .expect("insert account");
    row.get(0)
}

/// Seed an `audit_log` row directly, bypassing the emitter. Used by
/// `admin_lists.rs` to populate forensic data for `audit_log_list`
/// filter tests without driving real handler flows.
///
/// `metadata` is passed as `serde_json::Value`; the column is JSONB.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors the audit row's natural FK fan-out"
)]
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn seed_audit_log_row(
    pool: &Pool,
    event_type: &str,
    outcome: &str,
    actor_id: Option<uuid::Uuid>,
    account_id: Option<uuid::Uuid>,
    target_account_id: Option<uuid::Uuid>,
    target_actor_id: Option<uuid::Uuid>,
    metadata: Option<Value>,
) -> uuid::Uuid {
    let client = pool.get().await.expect("pool.get");
    let metadata_text = metadata.map(|v| v.to_string());
    let row = client
        .query_one(
            "INSERT INTO audit_log (event_type, outcome, actor_id, account_id,
                                    target_account_id, target_actor_id, metadata)
             VALUES ($1, $2, $3, $4, $5, $6, $7::text::jsonb)
             RETURNING id",
            &[
                &event_type,
                &outcome,
                &actor_id,
                &account_id,
                &target_account_id,
                &target_actor_id,
                &metadata_text,
            ],
        )
        .await
        .expect("insert audit_log");
    row.get(0)
}

/// Seed a `role_grant` row directly (no offer/accept flow). Used by
/// `audit_log_role_grant_history` tests that need a real `role_grant`
/// referenced by a `role_grant_create` audit row.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub async fn seed_role_grant_direct(
    pool: &Pool,
    actor_id: uuid::Uuid,
    role: &str,
    granted_by: Option<uuid::Uuid>,
) -> uuid::Uuid {
    let client = pool.get().await.expect("pool.get");
    let row = client
        .query_one(
            "INSERT INTO role_grant (actor_id, role, granted_by)
             VALUES ($1, $2, $3) RETURNING id",
            &[&actor_id, &role, &granted_by],
        )
        .await
        .expect("insert role_grant");
    row.get(0)
}

/// Build an `Arc<AuditEmitter>` pointed at the test pool — handlers fire
/// audit emissions through this; the spawned write tasks hit the same
/// shared DB and become visible to subsequent queries (after a small
/// settle, since emit is fire-and-forget).
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn build_audit(pool: Pool) -> Arc<AuditEmitter> {
    Arc::new(AuditEmitter::new(pool, Arc::default()))
}

/// Default no-op connection closer for handler tests.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn closer() -> Arc<dyn ConnectionCloser> {
    Arc::new(NoopConnectionCloser)
}

/// Build an `AuthenticatedActionContext` from the seeded auth + audit + closer
/// triad. Sets `client_ip: Some("127.0.0.1")` matching the integration
/// tests' default, and `credential_type: Some(Session)` — the browser caller,
/// which every handler admits; a test of a handler's own credential gate
/// overrides the field.
///
/// `post_commit` is fixed at `&NoopAuditPostCommit` — tests dispatch
/// handlers directly (no transaction wrap), so in-tx audit emits
/// INSERT immediately on the pool client and the post-commit notify
/// has nowhere to drain to. Tests that read `audit_log` rows directly
/// continue to work; tests that depend on listener fan-out would need
/// a synchronous test post-commit (none exist today).
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn ctx<'a>(
    auth: &'a RequestActorContext,
    audit: &'a Arc<AuditEmitter>,
    closer: &'a Arc<dyn ConnectionCloser>,
) -> AuthenticatedActionContext<'a> {
    AuthenticatedActionContext {
        auth,
        credential_type: Some(CredentialType::Session),
        audit,
        post_commit: &NoopAuditPostCommit,
        connection_closer: closer,
        notification_sender: noop_notification_sender(),
        client_ip: Some("127.0.0.1".to_owned()),
    }
}

/// Shared `'static` no-op notification sender for the test context
/// helper — lets `ctx()` keep its 3-arg signature while supplying the
/// new `notification_sender` field (tests don't observe WS fan-out).
/// `pub` so account-grain contexts (`api_token.rs`) can borrow it too.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn noop_notification_sender() -> &'static Arc<dyn NotificationSender> {
    static SENDER: std::sync::OnceLock<Arc<dyn NotificationSender>> = std::sync::OnceLock::new();
    SENDER.get_or_init(|| Arc::new(NoopNotificationSender))
}

/// A [`NotificationSender`] that records every send — the target account and
/// the frame parsed back to JSON — so a test reads what a handler's post-commit
/// drain sent, in order.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
#[derive(Debug, Default)]
pub struct RecordingNotificationSender {
    sent: parking_lot::Mutex<Vec<(uuid::Uuid, Value)>>,
}

#[allow(dead_code, reason = "each test binary uses only part of this module")]
impl RecordingNotificationSender {
    /// Take every send recorded so far, in order, leaving none.
    pub fn take(&self) -> Vec<(uuid::Uuid, Value)> {
        std::mem::take(&mut *self.sent.lock())
    }
}

impl NotificationSender for RecordingNotificationSender {
    fn send_to_account(&self, account_id: uuid::Uuid, message: &str) -> usize {
        let frame = serde_json::from_str(message).expect("a notification frame is JSON");
        self.sent.lock().push((account_id, frame));
        1
    }
}

/// [`ctx`] with a post-commit that collects the handler's queued effects and
/// a sender of the test's own — a test that observes fan-out runs the
/// handler, drains `post_commit` as the dispatcher would after its commit,
/// then reads the sender.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn ctx_observed<'a>(
    auth: &'a RequestActorContext,
    audit: &'a Arc<AuditEmitter>,
    closer: &'a Arc<dyn ConnectionCloser>,
    post_commit: &'a CollectingAuditPostCommit,
    notification_sender: &'a Arc<dyn NotificationSender>,
) -> AuthenticatedActionContext<'a> {
    AuthenticatedActionContext {
        post_commit,
        notification_sender,
        ..ctx(auth, audit, closer)
    }
}

/// [`fuz_testing::budgeted_pool`] on `db`: `checkouts` connections, then every
/// checkout refused — the fault for a handler that checks a connection out
/// *after* its credential was resolved on an earlier one (a pool that is simply
/// down fails the credential read first, and that is the credential-read
/// fault's answer, never the handler's own arm).
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn budgeted_pool(db: &TestDb, checkouts: usize) -> Pool {
    fuz_testing::budgeted_pool(db.url(), checkouts)
}

/// An offer predicate that admits everything — for suites about lock order
/// and query mechanics, not authority, and to prove a refusal happens in the
/// spine ahead of any consumer predicate.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub struct AdmitAll;

impl OfferCreateAuthorize for AdmitAll {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        _input: &'a OfferCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> futures::future::BoxFuture<'a, Result<bool, JsonrpcError>> {
        Box::pin(async { Ok(true) })
    }
}

/// A scope resolver that admits every scope — for suites that scope grants at
/// fresh uuids and aren't about whether the scope exists (`scope_rules.rs`
/// is).
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub struct AnyScope;

impl ScopeExists for AnyScope {
    fn exists<'a>(
        &'a self,
        _scope_id: uuid::Uuid,
        _db: &'a ActionDb<'a>,
    ) -> futures::future::BoxFuture<'a, Result<bool, JsonrpcError>> {
        Box::pin(async { Ok(true) })
    }
}

/// The scope kinds the suites scope at, every scope of them existing
/// ([`AnyScope`]).
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub const TEST_SCOPE_KINDS: [&str; 3] = ["classroom", "space", "test_scope"];

/// A registry of `roles`, each admin-grantable and applying at
/// [`TEST_SCOPE_KINDS`].
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn scoped_test_registry(roles: &[&str]) -> RoleRegistry {
    let kinds = ScopeKindRegistry::new(
        TEST_SCOPE_KINDS
            .iter()
            .map(|kind| ScopeKindSpec::new(*kind, AnyScope))
            .collect(),
    )
    .expect("valid kinds");
    RoleRegistry::with_scope_kinds(
        roles
            .iter()
            .map(|role| {
                RoleSpec::new(*role, vec![GrantPath::Admin])
                    .applicable_scope_kinds(TEST_SCOPE_KINDS)
            })
            .collect(),
        kinds,
    )
    .expect("valid registry")
}

/// The app roles the query-level suites offer directly, each admin-grantable
/// and applying at [`TEST_SCOPE_KINDS`].
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub static PERMISSIVE_ROLES: std::sync::LazyLock<RoleRegistry> = std::sync::LazyLock::new(|| {
    scoped_test_registry(&["teacher", "student", "lock_order_role", "scope_race_role"])
});

/// The grantor re-check the query-level suites accept and revoke under:
/// [`AdmitAll`] over [`PERMISSIVE_ROLES`], so only the spine's own rules
/// (a builtin needs a global `admin`, a grantor must be live) refuse.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn permissive_check<'a>(db: &'a ActionDb<'a>) -> OfferGrantorCheck<'a> {
    OfferGrantorCheck {
        authorize: &AdmitAll,
        roles: &PERMISSIVE_ROLES,
        db,
    }
}

/// A pool of one client over `url`, whose own checkout gives up after `wait`.
/// Opening and recycling the client keep a generous bound: a cold Postgres
/// connect can take longer than a short `wait`, and the bound a test exercises
/// is the wait for a held client.
#[allow(dead_code, reason = "each test binary uses only part of this module")]
pub fn one_client_pool(url: &str, wait: std::time::Duration) -> Pool {
    let config: tokio_postgres::Config = url.parse().expect("test URL parses");
    Pool::builder(deadpool_postgres::Manager::new(
        config,
        tokio_postgres::NoTls,
    ))
    .runtime(deadpool_postgres::Runtime::Tokio1)
    .max_size(1)
    .timeouts(deadpool_postgres::Timeouts {
        wait: Some(wait),
        ..fuz_db::checkout_timeouts(std::time::Duration::from_secs(5))
    })
    .build()
    .expect("pool builds")
}
