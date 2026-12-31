//! Integration tests for the login handler against a live database.
//!
//! Twin of `fuz_app`'s `src/test/auth/login_timing.db.test.ts` plus the
//! rate-limit + audit legs of `account_routes.ts`'s `POST /login`. The TS
//! spine is canonical for shape; these pin the same observable contract on
//! the Rust side:
//!
//! - **Enumeration prevention / dummy-hash equalization** — a missing account
//!   still runs a password `verify` against the pre-computed dummy hash, so
//!   present-vs-absent timing doesn't leak. The Rust shape selects the hash
//!   (real or dummy) then calls one `verify`, where TS has separate
//!   `verify_password` / `verify_dummy` methods; the behavior pinned here is
//!   identical (`fuz_app` `docs/security.md` §"Account Enumeration Prevention").
//! - **Record-on-failure / reset-on-success, account-grain only** — both
//!   counters record on a failed attempt; only the per-account one is cleared
//!   by a success. The IP aggregate is the backstop against one address
//!   guessing across many accounts, so a success must not refund it — see
//!   `login_ip_budget_survives_interleaved_successes`.
//! - **Audit rows** — both success and failure write a `login` audit row
//!   (failure carries `account_id` only when the account resolved).
//! - **Per-account session cap** — logging in past `DEFAULT_MAX_SESSIONS`
//!   evicts the oldest session rather than refusing the login, so the durable
//!   count stays at the cap and the survivors are the newest.
//! - **Rate-limit fast path** — an exhausted bucket returns 429 *before* any
//!   `verify` / DB work runs.
//! - **Login-success bound** — the per-account success bucket
//!   (`DEFAULT_LOGIN_SUCCESS_RATE_LIMIT`) is charged only by a minted session:
//!   the success past its bound is a 429 with `Retry-After`, a wrong password
//!   never charges it, and a full one refuses a wrong password too, before the
//!   verify. An unknown account reserves nothing; the 429 gives back the IP
//!   and account slots; a concurrent burst mints at most the cap; and a mint
//!   refused on a changed account, or failed, leaves the bucket uncharged.
//! - **Denial timing floor** — both 401 paths elapse at least the configured
//!   floor, so the residual DB-presence delta between "no such account" and
//!   "account exists, wrong password" isn't an enumeration oracle (the
//!   `timing.rs` unit tests pin the `max(work, floor)` mechanism under a
//!   paused clock; these pin that the handler applies it end-to-end).

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use axum::body::{Body, Bytes};
use axum::extract::{Extension, FromRequest as _, Request, State};
use axum::http::{
    HeaderMap, StatusCode, header::CONTENT_TYPE, header::ORIGIN, header::RETRY_AFTER,
    header::SET_COOKIE,
};
use axum::response::Response;
use futures::future::{BoxFuture, FutureExt};
use fuz_auth::account_login::{DEFAULT_LOGIN_FAIL_FLOOR_MS, DEFAULT_LOGIN_FAIL_JITTER_MS};
use fuz_auth::account_rate_keys::login_account_rate_key;
use fuz_auth::{
    AccountRouteState, AuditEmitter, ConnectionCloseTarget, ConnectionCloser,
    DEFAULT_LOGIN_SUCCESS_RATE_LIMIT, DEFAULT_MAX_SESSIONS, HashedPassword, NoopConnectionCloser,
    PASSWORD_LENGTH_MAX, PasswordHashError, PasswordHasher, RateLimitResult, RateLimiter,
    RateLimiterOptions, USERNAME_PROVIDED_LENGTH_MAX, login_handler, query_session_enforce_limit,
};
use fuz_db::Pool;
use fuz_http::{ClientIp, InboundBody};
use fuz_testing::{
    RecordingConnectionCloser, execute_sql, query_scalar, response_text, unreachable_pool,
};

use crate::common;
use common::doubles::CommitProbingCloser;
use common::{fresh_db, fresh_postgres_db};

/// Sentinel returned by [`RecordingHasher::dummy_hash`] — the login handler
/// feeds this to `verify` on the account-not-found path, so a recorded value
/// equal to it proves the miss was equalized against a dummy verify.
const DUMMY_HASH_SENTINEL: &str = "$argon2id$dummy$recording-sentinel";

/// A `PasswordHasher` that records every hash passed to `verify` and accepts a
/// single configured password. Lets the tests assert *which* stored hash the
/// handler verified against (the equalization mechanism) deterministically,
/// without a flaky wall-clock measurement — the same role the TS twin's
/// `verify_password` / `verify_dummy` call counters play.
struct RecordingHasher {
    /// `verify` returns `true` exactly when the supplied password equals this.
    accept_password: String,
    /// Each `verify` call appends the `hash` argument it received.
    verify_hashes: Arc<Mutex<Vec<String>>>,
}

impl RecordingHasher {
    fn new(accept_password: &str) -> (Arc<Self>, Arc<Mutex<Vec<String>>>) {
        let verify_hashes = Arc::new(Mutex::new(Vec::new()));
        let hasher = Arc::new(Self {
            accept_password: accept_password.to_owned(),
            verify_hashes: Arc::clone(&verify_hashes),
        });
        (hasher, verify_hashes)
    }
}

impl PasswordHasher for RecordingHasher {
    fn hash(
        &self,
        _password: String,
    ) -> BoxFuture<'static, Result<HashedPassword, PasswordHashError>> {
        async move { Ok(HashedPassword::new("recording-hash".to_owned())) }.boxed()
    }

    fn verify(
        &self,
        password: String,
        hash: String,
    ) -> BoxFuture<'static, Result<bool, fuz_auth::PasswordWorkBusy>> {
        self.verify_hashes.lock().unwrap().push(hash);
        let ok = password == self.accept_password;
        async move { Ok(ok) }.boxed()
    }

    fn dummy_hash(&self) -> &'static str {
        DUMMY_HASH_SENTINEL
    }
}

/// Build an `AccountRouteState` with the supplied hasher + rate limiters and
/// no-op everything else. The fixture gate's one-origin allowlist (no `Origin`
/// header ⇒ allowed); `bootstrap_available` is irrelevant to login.
fn build_state(
    pool: Pool,
    hasher: Arc<dyn PasswordHasher>,
    audit: Arc<AuditEmitter>,
    login_ip_rate_limiter: Option<Arc<RateLimiter>>,
    login_account_rate_limiter: Option<Arc<RateLimiter>>,
) -> AccountRouteState {
    let connection_closer: Arc<dyn ConnectionCloser> = Arc::new(NoopConnectionCloser);
    AccountRouteState {
        gate: fuz_testing::testing_auth_gate(pool),
        password_hasher: hasher,
        audit,
        connection_closer,
        bootstrap_available: Arc::new(AtomicBool::new(false)),
        login_ip_rate_limiter,
        login_account_rate_limiter,
        login_success_rate_limiter: None,
        // production values: the denial-floor tests below pin them end to end
        login_fail_floor_ms: DEFAULT_LOGIN_FAIL_FLOOR_MS,
        login_fail_jitter_ms: DEFAULT_LOGIN_FAIL_JITTER_MS,
        inbound_budget: fuz_http::InboundBytesBudget::new(),
    }
}

/// Serialize a `{username, password}` login body to `Bytes` (the handler
/// takes the raw body so it controls the parse-error → 400 mapping).
fn login_body(username: &str, password: &str) -> Bytes {
    Bytes::from(
        serde_json::to_vec(&serde_json::json!({ "username": username, "password": password }))
            .expect("serialize login body"),
    )
}

/// Headers for a JSON body, as every real login request carries.
fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
    headers
}

/// Drive `login_handler` directly. Returns the raw `Response` — the tests read
/// `.status()` / `.headers()` (no body parse needed for these assertions).
async fn call_login(
    state: &AccountRouteState,
    ip: Option<&str>,
    username: &str,
    password: &str,
) -> Response {
    let client_ip = ip.map(|s| Extension(ClientIp(s.to_owned())));
    login_handler(
        State(state.clone()),
        client_ip,
        json_headers(),
        read(state, login_body(username, password)).await,
    )
    .await
}

/// `bytes` as a body read under `state`'s budget, as a request hands the
/// handler one.
async fn read(state: &AccountRouteState, bytes: Bytes) -> InboundBody {
    InboundBody::from_request(Request::new(Body::from(bytes)), state)
        .await
        .expect("the body reads")
}

/// Seed an `account` row with a chosen `password_hash` (canonical lowercase
/// username) and return its id. The `RecordingHasher` makes the stored hash's
/// *value* the assertion target, so it's a literal here, not a real Argon2 string.
async fn seed_account_with_hash(pool: &Pool, username: &str, password_hash: &str) -> uuid::Uuid {
    query_scalar(
        pool,
        "INSERT INTO account (username, password_hash) VALUES ($1, $2) RETURNING id",
        &[&username, &password_hash],
    )
    .await
}

/// Seed an `account` row with a chosen email + `password_hash` and return its
/// id. Backs the username-or-email lookup tests — the email is stored with its
/// original case so the case-insensitive lookup assertion is meaningful.
async fn seed_account_with_email_and_hash(
    pool: &Pool,
    username: &str,
    email: &str,
    password_hash: &str,
) -> uuid::Uuid {
    query_scalar(
        pool,
        "INSERT INTO account (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
        &[&username, &email, &password_hash],
    )
    .await
}

// -- Pre-DB guards (no Postgres) --------------------------------------------

#[tokio::test]
async fn login_rejects_invalid_input() {
    // The input guards at the top of the handler mirror the TS `LoginInput`
    // schema (`UsernameProvided` non-empty / max 255 / non-empty-after-trim,
    // `PasswordProvided` non-empty / max 300): every malformed-body shape 400s
    // *before* any DB lookup or password verify, never falling through to a
    // lookup-miss 401.
    let (hasher, verify_hashes) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let state = build_state(unreachable_pool(), hasher, audit, None, None);

    let oversized_password = "a".repeat(PASSWORD_LENGTH_MAX + 1);
    let oversized_username = "a".repeat(USERNAME_PROVIDED_LENGTH_MAX + 1);
    // 256 `\u{00FC}` is 512 bytes and 256 UTF-16 code units — over the
    // ceiling in the units the twin counts, not merely in bytes.
    let oversized_multibyte_username = "\u{00FC}".repeat(USERNAME_PROVIDED_LENGTH_MAX + 1);
    for (label, username, password) in [
        ("empty username", "", "valid-password-123"),
        ("whitespace-only username", "   ", "valid-password-123"),
        ("oversized password", "alice", oversized_password.as_str()),
        (
            "oversized username",
            oversized_username.as_str(),
            "valid-password-123",
        ),
        (
            "oversized multibyte username",
            oversized_multibyte_username.as_str(),
            "valid-password-123",
        ),
        ("empty password", "alice", ""),
    ] {
        let response = call_login(&state, None, username, password).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{label} must be rejected with 400"
        );
    }
    assert!(
        verify_hashes.lock().unwrap().is_empty(),
        "rejected input must not reach the password verify"
    );
}

#[tokio::test]
async fn login_rejects_unknown_body_field() {
    // `deny_unknown_fields` on `LoginInput` mirrors the TS `object`: an
    // extra body key fails deserialization and the handler maps it to 400
    // `invalid_request_body` (not axum's default 422, not a silent ignore),
    // before any DB / verify work.
    let (hasher, verify_hashes) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let state = build_state(unreachable_pool(), hasher, audit, None, None);

    let body = Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "username": "alice",
            "password": "valid-password-123",
            "foo": "bar",
        }))
        .expect("serialize login body"),
    );
    let body = read(&state, body).await;
    let response = login_handler(State(state), None, json_headers(), body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        verify_hashes.lock().unwrap().is_empty(),
        "unknown-field body must not reach the password verify"
    );
}

/// With the budget spent, a login of the wrong content type still answers
/// its 415: the refusal is the handler's to place, after its own checks.
#[tokio::test]
async fn a_spent_budget_leaves_the_content_type_refusal_first() {
    let (hasher, _) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let state = build_state(unreachable_pool(), hasher, audit, None, None);
    let _hog = state
        .inbound_budget
        .try_charge(fuz_http::INBOUND_BYTES_BUDGET_PER_PROCESS)
        .unwrap();
    let body = read(&state, login_body("alice", "valid-password-123")).await;
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, "text/plain".parse().unwrap());
    let response = login_handler(State(state.clone()), None, headers, body).await;
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

/// And a password change with no credential still answers its 401: on that
/// route the credential is checked ahead of the body.
#[tokio::test]
async fn a_spent_budget_leaves_the_password_routes_401_first() {
    let (hasher, _) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let state = build_state(unreachable_pool(), hasher, audit, None, None);
    let _hog = state
        .inbound_budget
        .try_charge(fuz_http::INBOUND_BYTES_BUDGET_PER_PROCESS)
        .unwrap();
    let body = read(
        &state,
        Bytes::from_static(br#"{"current_password":"a","new_password":"b"}"#),
    )
    .await;
    let response =
        fuz_auth::password_handler(State(state.clone()), None, json_headers(), body).await;
    assert_eq!(
        response_text(response).await,
        (
            StatusCode::UNAUTHORIZED,
            r#"{"error":"authentication_required"}"#.to_owned()
        )
    );
}

/// **The budget, then the scan, then the parse.** With the server's in-flight
/// budget spent a login body isn't read, so it is the flat 503 whatever it
/// holds; with room for its text and not its tokens, one past the token cap is
/// `invalid_json_body` and a valid one the 503, before any lookup or verify.
/// Once the budget frees the same body reaches the handler, and its charge is
/// released with the response.
#[tokio::test]
async fn login_charges_then_scans_then_parses() {
    let (hasher, verify_hashes) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let state = build_state(unreachable_pool(), hasher, audit, None, None);
    let over_cap = Bytes::from(format!(
        r#"{{"username":"alice","password":[{}]}}"#,
        vec!["0"; fuz_http::MAX_JSON_TOKENS].join(",")
    ));

    let unavailable = (
        StatusCode::SERVICE_UNAVAILABLE,
        r#"{"error":"service_unavailable"}"#.to_owned(),
    );
    let body = login_body("alice", "valid-password-123");

    // spent: neither body is read, so each is the 503 whatever it holds
    let hog = state
        .inbound_budget
        .try_charge(fuz_http::INBOUND_BYTES_BUDGET_PER_PROCESS)
        .unwrap();
    for bytes in [over_cap.clone(), body.clone()] {
        let refused = read(&state, bytes).await;
        let response = login_handler(State(state.clone()), None, json_headers(), refused).await;
        assert_eq!(response_text(response).await, unavailable);
    }
    drop(hog);

    // room for the text and not for its tokens: past the cap is the 400, since
    // the scan comes ahead of the tokens' charge
    let hog = state
        .inbound_budget
        .try_charge(fuz_http::INBOUND_BYTES_BUDGET_PER_PROCESS - over_cap.len())
        .unwrap();
    let held = read(&state, over_cap).await;
    let response = login_handler(State(state.clone()), None, json_headers(), held).await;
    assert_eq!(
        response_text(response).await,
        (
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_json_body"}"#.to_owned()
        )
    );
    drop(hog);
    let hog = state
        .inbound_budget
        .try_charge(fuz_http::INBOUND_BYTES_BUDGET_PER_PROCESS - body.len())
        .unwrap();
    let held = read(&state, body.clone()).await;
    let response = login_handler(State(state.clone()), None, json_headers(), held).await;
    assert_eq!(response_text(response).await, unavailable);
    assert!(verify_hashes.lock().unwrap().is_empty());

    drop(hog);
    // past the budget, the handler runs: its lookup hits the dead pool
    let body = read(&state, body).await;
    let response = login_handler(State(state.clone()), None, json_headers(), body).await;
    assert_ne!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        state.inbound_budget.available(),
        fuz_http::INBOUND_BYTES_BUDGET_PER_PROCESS
    );
}

#[tokio::test]
async fn login_answers_invalid_json_body_for_a_non_object_body() {
    // The twin's input validation: a body that doesn't parse, or parses to
    // anything but an object, is `invalid_json_body` — never the schema
    // refusal `invalid_request_body`.
    let (hasher, verify_hashes) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let state = build_state(unreachable_pool(), hasher, audit, None, None);

    for body in ["{", "", "[]", "null", "5"] {
        let response = login_handler(
            State(state.clone()),
            None,
            json_headers(),
            read(&state, Bytes::from(body)).await,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body:?}");
        assert_eq!(
            response_text(response).await.1,
            r#"{"error":"invalid_json_body"}"#,
            "{body:?}"
        );
    }
    assert!(
        verify_hashes.lock().unwrap().is_empty(),
        "a non-object body must not reach the password verify"
    );
}

#[tokio::test]
async fn login_rejects_disallowed_origin() {
    // The origin gate runs first in `login_handler`: a request whose `Origin`
    // isn't in the allowlist is refused 403 before any DB / verify work. The
    // predicate itself is fuz_http-tested; this pins that it's *wired in*.
    let (hasher, verify_hashes) = RecordingHasher::new("unused");
    let connection_closer: Arc<dyn ConnectionCloser> = Arc::new(NoopConnectionCloser);
    let state = AccountRouteState {
        gate: fuz_testing::testing_auth_gate(unreachable_pool()),
        password_hasher: hasher,
        audit: Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default())),
        connection_closer,
        bootstrap_available: Arc::new(AtomicBool::new(false)),
        login_ip_rate_limiter: None,
        login_account_rate_limiter: None,
        login_success_rate_limiter: None,
        login_fail_floor_ms: DEFAULT_LOGIN_FAIL_FLOOR_MS,
        login_fail_jitter_ms: DEFAULT_LOGIN_FAIL_JITTER_MS,
        inbound_budget: fuz_http::InboundBytesBudget::new(),
    };

    let mut headers = json_headers();
    headers.insert(ORIGIN, "http://evil.example".parse().unwrap());
    let body = read(&state, login_body("alice", "correct-password")).await;
    let response = login_handler(State(state), None, headers, body).await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        verify_hashes.lock().unwrap().is_empty(),
        "origin-denied request must not reach the password verify"
    );
}

#[tokio::test]
async fn login_refuses_bodies_a_browser_sends_without_a_preflight() {
    // a `text/plain` (or untyped) POST reaches the server from any page with
    // no CORS preflight, carrying the session cookie when the page is
    // same-site (another localhost port), so the handler refuses it before
    // the body is read
    let (hasher, verify_hashes) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let state = build_state(unreachable_pool(), hasher, audit, None, None);

    let mut text_plain = HeaderMap::new();
    text_plain.insert(CONTENT_TYPE, "text/plain;charset=UTF-8".parse().unwrap());
    for headers in [HeaderMap::new(), text_plain] {
        let response = login_handler(
            State(state.clone()),
            None,
            headers,
            read(&state, login_body("alice", "correct-password")).await,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    assert!(
        verify_hashes.lock().unwrap().is_empty(),
        "a refused content type must not reach the password verify"
    );
}

// -- Enumeration prevention / dummy-hash equalization -----------------------

#[tokio::test]
async fn login_missing_account_verifies_against_dummy_hash() {
    // The account-not-found path must still run `verify` against the dummy
    // hash so its timing matches a real wrong-password attempt. Deterministic
    // shadow of the wall-clock property: the recorded hash is the dummy.
    let pool = fresh_db().await;
    let (hasher, verify_hashes) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let response = call_login(&state, Some("1.2.3.4"), "ghost", "any-password-123").await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let recorded = verify_hashes.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![DUMMY_HASH_SENTINEL.to_owned()],
        "missing account must run exactly one verify, against the dummy hash"
    );
}

#[tokio::test]
async fn login_username_ceiling_counts_utf16_code_units() {
    // `UsernameProvided` caps at 255 on `String.length` — UTF-16 code
    // units. 200 `\u{00FC}` is 400 bytes but only 200 units, so a byte count
    // refused a username the twin admits. Admitted here means the guard falls
    // through to the lookup: a miss 401 against the dummy hash, not a 400.
    let pool = fresh_db().await;
    let (hasher, verify_hashes) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let username = "\u{00FC}".repeat(200);
    assert_eq!(username.len(), 400, "bytes");
    let response = call_login(&state, Some("1.2.3.4"), &username, "any-password-123").await;

    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "200 code units is under the {USERNAME_PROVIDED_LENGTH_MAX} ceiling"
    );
    assert_eq!(
        verify_hashes.lock().unwrap().clone(),
        vec![DUMMY_HASH_SENTINEL.to_owned()],
        "an admitted username reaches the lookup, not the malformed-body 400"
    );
}

#[tokio::test]
async fn login_wrong_password_verifies_against_real_hash() {
    // The non-diverging sibling of the dummy-hash test: an existing account
    // with a wrong password verifies against the *real* stored hash. Both this
    // and the missing-account path run one verify — that's the equalization.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, verify_hashes) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let response = call_login(&state, Some("1.2.3.4"), "alice", "wrong-password").await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let recorded = verify_hashes.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec!["stored-hash-alice".to_owned()],
        "existing account must verify against its real stored hash, not the dummy"
    );
}

// -- Username-or-email lookup -----------------------------------------------

#[tokio::test]
async fn login_by_email_case_insensitively_resolves_account() {
    // Twin of fuz_app's `query_account_with_password_hash`: the login
    // identifier matches against email as well as username, case-insensitively.
    // Seed a mixed-case email, log in with the all-lowercase form + correct
    // password ⇒ 200 + Set-Cookie, and the recorded verify hash is the *real*
    // stored hash (proving the email lookup resolved the account, not the
    // dummy-hash miss path). Cross-impl parity is pinned end-to-end by
    // `fuz_app`'s `identity_parity` cross suite; this is the Rust-native pin.
    let pool = fresh_db().await;
    let alice_id =
        seed_account_with_email_and_hash(&pool, "alice", "Alice@Example.com", "stored-hash-alice")
            .await;
    let (hasher, verify_hashes) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let response = call_login(
        &state,
        Some("1.2.3.4"),
        "alice@example.com",
        "correct-password",
    )
    .await;

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "login by the lowercased form of a mixed-case stored email must succeed"
    );
    assert!(
        response.headers().contains_key(SET_COOKIE),
        "successful email login must set the session cookie"
    );
    let recorded = verify_hashes.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec!["stored-hash-alice".to_owned()],
        "email lookup must resolve the real account (verify its stored hash, not the dummy)"
    );

    let session_count: i64 = query_scalar(
        &pool,
        "SELECT COUNT(*) FROM auth_session WHERE account_id = $1",
        &[&alice_id],
    )
    .await;
    assert_eq!(session_count, 1, "exactly one session row created");
}

#[tokio::test]
async fn login_by_username_still_resolves_when_account_has_email() {
    // Regression guard for the `OR`-query: adding the email branch must not
    // break the username branch. An account that also carries an email still
    // logs in by its username.
    let pool = fresh_db().await;
    seed_account_with_email_and_hash(&pool, "alice", "alice@example.com", "stored-hash-alice")
        .await;
    let (hasher, verify_hashes) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let response = call_login(&state, Some("1.2.3.4"), "alice", "correct-password").await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        verify_hashes.lock().unwrap().clone(),
        vec!["stored-hash-alice".to_owned()],
        "username lookup must still resolve the account when it also has an email"
    );
}

// -- Record-on-failure / account-grain reset-on-success ---------------------

#[tokio::test]
async fn login_failure_records_rate_limit() {
    // A failed attempt records against both the IP and per-account buckets.
    // `max_attempts: 1` makes the post-failure `check` observably `Limited`.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let one = || {
        Arc::new(RateLimiter::new(RateLimiterOptions {
            max_attempts: 1,
            window_ms: 60_000,
            max_keys: None,
        }))
    };
    let ip_limiter = one();
    let account_limiter = one();
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        Some(Arc::clone(&ip_limiter)),
        Some(Arc::clone(&account_limiter)),
    );

    // First (and only) attempt: pre-checks pass at count 0, verify fails,
    // both buckets record.
    let response = call_login(&state, Some("10.0.0.5"), "alice", "wrong-password").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    assert!(
        matches!(
            ip_limiter.check("10.0.0.5"),
            RateLimitResult::Limited { .. }
        ),
        "IP bucket must record the failed attempt"
    );
    // Existing account ⇒ the per-account key is the account's.
    assert!(
        matches!(
            account_limiter.check(&login_account_rate_key(alice_id)),
            RateLimitResult::Limited { .. }
        ),
        "per-account bucket must record the failed attempt"
    );
}

#[tokio::test]
async fn login_misses_naming_an_account_id_leave_its_bucket_alone() {
    // A miss is keyed by the submitted string and a hit by the account, in
    // separate key spaces: misses that submit alice's id as a username spend
    // nothing of alice's.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let account_limiter = Arc::new(RateLimiter::new(RateLimiterOptions {
        max_attempts: 1,
        window_ms: 60_000,
        max_keys: None,
    }));
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        None,
        Some(Arc::clone(&account_limiter)),
    );

    let miss = call_login(
        &state,
        Some("10.0.0.5"),
        &alice_id.to_string(),
        "wrong-password",
    )
    .await;
    assert_eq!(miss.status(), StatusCode::UNAUTHORIZED);

    let hit = call_login(&state, Some("10.0.0.5"), "alice", "wrong-password").await;
    assert_eq!(hit.status(), StatusCode::UNAUTHORIZED, "not 429");
}

#[tokio::test]
async fn login_success_resets_rate_limit() {
    // A successful login resets the per-account bucket. Counterfactual that
    // makes the reset observable: with `max_attempts: 3`, pre-seed 2 records
    // (pre-check still passes), succeed, then record 2 more — `Allowed` only
    // if the reset cleared the prior 2 (2 < 3); without the reset it would be
    // 4 ≥ 3 ⇒ `Limited`.
    //
    // The IP bucket is deliberately *not* symmetric — success must never clear
    // it. `login_ip_budget_survives_interleaved_successes` below is that half.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let account_limiter = Arc::new(RateLimiter::new(RateLimiterOptions {
        max_attempts: 3,
        window_ms: 60_000,
        max_keys: None,
    }));
    let account_key = login_account_rate_key(alice_id);
    account_limiter.record(&account_key);
    account_limiter.record(&account_key);
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        None,
        Some(Arc::clone(&account_limiter)),
    );

    let response = call_login(&state, Some("10.0.0.5"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::OK);

    account_limiter.record(&account_key);
    account_limiter.record(&account_key);
    assert!(
        account_limiter.check(&account_key).is_allowed(),
        "success must have reset the per-account bucket (else 2 pre + 2 post ≥ 3 ⇒ Limited)"
    );
}

#[tokio::test]
async fn login_success_records_nothing_on_the_ip_bucket() {
    // A success neither clears the IP bucket nor charges it: both reservations
    // are released. With `max_attempts: 1`, one success that charged the
    // bucket would leave it `Limited`.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let ip_limiter = limiter_of(1);
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        Some(Arc::clone(&ip_limiter)),
        None,
    );

    let response = call_login(&state, Some("10.0.0.12"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::OK);

    assert!(
        ip_limiter.check("10.0.0.12").is_allowed(),
        "a success must not charge the IP bucket"
    );
}

#[tokio::test]
async fn login_burst_of_correct_logins_all_succeed_past_the_ip_cap() {
    // Attempts count while in flight whatever their outcome, so a burst of
    // correct logins from one address meets the cap too. The ones past it wait
    // for a slot (up to `RESERVATION_WAIT_MAX`, at most the cap of them) rather
    // than being refused: a burst of twice the cap all succeeds, later.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let ip_limiter = limiter_of(3);
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        Some(Arc::clone(&ip_limiter)),
        None,
    );

    let responses = futures::future::join_all(
        (0..6).map(|_| call_login(&state, Some("10.0.0.13"), "alice", "correct-password")),
    )
    .await;

    let statuses: Vec<StatusCode> = responses.iter().map(Response::status).collect();
    assert!(
        statuses.iter().all(|s| *s == StatusCode::OK),
        "{statuses:?}"
    );
    assert!(ip_limiter.check("10.0.0.13").is_allowed());
}

#[tokio::test]
async fn login_ip_budget_survives_interleaved_successes() {
    // The backstop against one address guessing across many accounts, stated
    // adversarially: N failed guesses against *distinct* usernames from one IP,
    // interleaved with the attacker's own successful logins, must still 429
    // within a bounded total-request budget.
    //
    // This is the shape the reset made unbounded — the attacker needs only one
    // credential of their own (or, under open signup, none at all), and each
    // success zeroed the budget shared by every account reachable from that
    // address. The `budget` bound is what makes the test adversarial rather than
    // a behavior snapshot: a "decrement instead of zero" implementation still
    // loops forever at the cap and fails here, which is the point — that
    // alternative reads as a moderate compromise and is not one.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "attacker", "stored-hash-attacker").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let max_attempts = 3_u32;
    let ip_limiter = Arc::new(RateLimiter::new(RateLimiterOptions {
        max_attempts,
        window_ms: 60_000,
        max_keys: None,
    }));
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        Some(Arc::clone(&ip_limiter)),
        None,
    );

    // Either leg may be the one that trips: the aggregate governs the *address*,
    // so once it fills, the attacker's own login is refused alongside the
    // guesses. That is the property — there is no move from this IP that buys
    // more attempts.
    let attacker_ip = Some("10.0.0.5");
    let mut budget = 0_u32;
    let mut limited = false;

    'spray: for i in 0..12 {
        // The attacker's own successful login — the move that must not refund
        // the whole IP window — then one guess against a fresh victim username,
        // so the per-account bucket never accumulates and only the IP aggregate
        // can stop this.
        for (username, password, expected) in [
            ("attacker".to_owned(), "correct-password", StatusCode::OK),
            (format!("victim_{i}"), "wrong", StatusCode::UNAUTHORIZED),
        ] {
            let response = call_login(&state, attacker_ip, &username, password).await;
            budget += 1;
            if response.status() == StatusCode::TOO_MANY_REQUESTS {
                limited = true;
                break 'spray;
            }
            assert_eq!(
                response.status(),
                expected,
                "unexpected status for {username}"
            );
        }
    }

    assert!(
        limited,
        "the per-IP aggregate must eventually 429 the spray"
    );
    assert!(
        budget <= 8,
        "interleaved successes must not extend the per-IP budget (spent {budget} requests)"
    );
}

// -- Audit rows -------------------------------------------------------------

#[tokio::test]
async fn login_failure_missing_account_audits_without_account_id() {
    // Failure on the account-not-found path: a `login` failure row carrying the
    // submitted (canonical) username and the client IP, but **no** `account_id`
    // (there is no account to attribute it to).
    let pool = fresh_db().await;
    let (hasher, _) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, Arc::clone(&audit), None, None);

    let response = call_login(&state, Some("9.9.9.9"), "Ghost", "any-password-123").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A failure row is spawned, never awaited by the handler: drain it.
    audit.drain_inflight().await;
    let client = pool.get().await.expect("pool.get");
    let row = client
        .query_one(
            "SELECT outcome, account_id, ip, metadata::text FROM audit_log
             WHERE event_type = 'login' AND outcome = 'failure'
             ORDER BY seq DESC LIMIT 1",
            &[],
        )
        .await
        .expect("audit row");
    let outcome: String = row.get(0);
    let account_id: Option<uuid::Uuid> = row.get(1);
    let ip: Option<String> = row.get(2);
    let metadata: Option<String> = row.get(3);
    assert_eq!(outcome, "failure");
    assert_eq!(
        account_id, None,
        "missing account ⇒ no account_id attribution"
    );
    assert_eq!(ip.as_deref(), Some("9.9.9.9"));
    assert_eq!(metadata, None, "the row holds nothing that was typed");
}

#[tokio::test]
async fn login_failure_wrong_password_audits_with_account_id() {
    // The sibling failure path: an existing account with a wrong password
    // attributes the failure row to `account_id` (the account resolved before
    // the password check failed).
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, Arc::clone(&audit), None, None);

    let response = call_login(&state, Some("9.9.9.9"), "alice", "wrong-password").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    audit.drain_inflight().await;
    let client = pool.get().await.expect("pool.get");
    let row = client
        .query_one(
            "SELECT account_id, metadata::text FROM audit_log
             WHERE event_type = 'login' AND outcome = 'failure'
             ORDER BY seq DESC LIMIT 1",
            &[],
        )
        .await
        .expect("audit row");
    let account_id: Option<uuid::Uuid> = row.get(0);
    let metadata: Option<String> = row.get(1);
    assert_eq!(
        account_id,
        Some(alice_id),
        "found-but-wrong-password failure attributes to the account"
    );
    assert_eq!(metadata, None, "the account is named by its id alone");
}

/// A password typed into the username box, or as a wrong password, is in no
/// failure row. The line logged for a row that can't be written is the row
/// itself (`dropped_row_json`), so it holds none of it either.
#[tokio::test]
async fn a_failed_login_stores_nothing_that_was_typed() {
    const TYPED: &str = "hunter2-typed-here";
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, Arc::clone(&audit), None, None);

    // in the username box, as an unknown account and beside a real password
    for (username, password) in [
        (TYPED, TYPED),
        (TYPED, "correct-password"),
        ("alice", TYPED),
    ] {
        let response = call_login(&state, Some("9.9.9.9"), username, password).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    audit.drain_inflight().await;
    let client = pool.get().await.expect("pool.get");
    let rows = client
        .query(
            "SELECT metadata::text FROM audit_log
             WHERE event_type = 'login' AND outcome = 'failure'",
            &[],
        )
        .await
        .expect("audit rows");
    assert_eq!(rows.len(), 3, "a row for each attempt");
    for row in &rows {
        let metadata: Option<String> = row.get(0);
        assert_eq!(metadata, None);
    }
    let holding: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM audit_log WHERE COALESCE(metadata::text, '') LIKE $1",
            &[&format!("%{TYPED}%")],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(holding, 0);
}

#[tokio::test]
async fn login_success_audits_and_creates_session() {
    // The success chain: 200 + `Set-Cookie`, a real `auth_session` row keyed by
    // the blake3 hash of the issued token, and a `login` success audit row
    // attributed to the account.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let response = call_login(&state, Some("9.9.9.9"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers().contains_key(SET_COOKIE),
        "successful login must set the session cookie"
    );

    let client = pool.get().await.expect("pool.get");
    // Exactly one active session for the account.
    let session_count: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM auth_session WHERE account_id = $1",
            &[&alice_id],
        )
        .await
        .expect("session count")
        .get(0);
    assert_eq!(session_count, 1, "exactly one session row created");

    let row = client
        .query_one(
            "SELECT outcome, account_id FROM audit_log
             WHERE event_type = 'login' AND outcome = 'success'
             ORDER BY seq DESC LIMIT 1",
            &[],
        )
        .await
        .expect("audit row");
    let outcome: String = row.get(0);
    let account_id: Option<uuid::Uuid> = row.get(1);
    assert_eq!(outcome, "success");
    assert_eq!(account_id, Some(alice_id));
}

// -- Per-account session cap ------------------------------------------------

#[tokio::test]
async fn login_beyond_the_cap_evicts_the_oldest_sessions() {
    // The per-account concurrent-session cap. `login_success_audits_and_creates_session`
    // above pins one login ⇒ one row; this pins the bound: `DEFAULT_MAX_SESSIONS + 1`
    // logins leave exactly `DEFAULT_MAX_SESSIONS` durable rows, and the survivors are
    // the newest ones — the first login's session is the one evicted, so its cookie no
    // longer resolves.
    //
    // Both halves matter. The count alone would pass against an implementation that
    // evicted the row it just inserted; asserting *which* hashes survive is what pins
    // evict-oldest rather than evict-something. Deleting the
    // `query_session_enforce_limit` call in `account_login.rs` fails this on the count
    // assertion (6 rows, not 5).
    //
    // Each login is its own transaction, so the `created_at` values are distinct and
    // the `id DESC` tie-breaker never engages here — this pins the cap, not the
    // tie-break, nor concurrent logins, which take turns on the account row
    // (`credential_mint_race.rs` pins that).
    //
    // The evicted session is also *closed*: the handler hands its hash to the
    // `ConnectionCloser` (and no other), so the connections it opened end with the
    // row. The cap's first `DEFAULT_MAX_SESSIONS` logins close nothing.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let mut state = build_state(pool.clone(), hasher, audit, None, None);
    let closer = Arc::new(RecordingConnectionCloser::default());
    state.connection_closer = Arc::<RecordingConnectionCloser>::clone(&closer);

    // One more login than the cap admits. Each returns its own `Set-Cookie`, so the
    // stored hashes are recovered from the DB in creation order rather than by
    // re-deriving them from the cookie (which would need the signing format).
    let logins = usize::try_from(DEFAULT_MAX_SESSIONS).expect("cap fits usize") + 1;
    let mut created_hashes = Vec::with_capacity(logins);
    for i in 0..logins {
        let response = call_login(&state, Some("9.9.9.9"), "alice", "correct-password").await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "login {} of {logins} must succeed — the cap evicts, it never refuses",
            i + 1
        );
        assert!(
            response.headers().contains_key(SET_COOKIE),
            "every login past the cap still issues a working session cookie"
        );
        created_hashes.push(newest_session_hash(&pool, &alice_id).await);
        if i + 1 < logins {
            assert!(
                closer.closed().is_empty(),
                "login {} of {logins} is within the cap and must close nothing",
                i + 1
            );
        }
    }

    let client = pool.get().await.expect("pool.get");
    let session_count: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM auth_session WHERE account_id = $1",
            &[&alice_id],
        )
        .await
        .expect("session count")
        .get(0);
    assert_eq!(
        session_count, DEFAULT_MAX_SESSIONS,
        "{logins} logins must leave exactly the cap ({DEFAULT_MAX_SESSIONS}) durable sessions"
    );

    // The survivors are the newest `DEFAULT_MAX_SESSIONS` — i.e. every hash except
    // the first one created.
    let surviving: Vec<String> = client
        .query(
            "SELECT id FROM auth_session WHERE account_id = $1 ORDER BY created_at ASC",
            &[&alice_id],
        )
        .await
        .expect("session ids")
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(
        surviving,
        created_hashes[1..],
        "the oldest session must be the evicted one; the newest {DEFAULT_MAX_SESSIONS} survive"
    );
    assert!(
        !surviving.contains(&created_hashes[0]),
        "the first login's session must no longer resolve"
    );
    assert_eq!(
        closer.closed(),
        [ConnectionCloseTarget::Session(created_hashes[0].clone())],
        "the evicted session's connections — and only its — must be closed"
    );
}

/// Read back the most recently created session hash for an account.
///
/// The handler returns the raw token inside a *signed* cookie, so recovering
/// the stored hash from the response would mean re-implementing the cookie
/// format in the test. Reading the newest row is equivalent for this purpose
/// and keeps the assertion on the durable state, which is what the cap
/// governs.
async fn newest_session_hash(pool: &Pool, account_id: &uuid::Uuid) -> String {
    query_scalar(
        pool,
        "SELECT id FROM auth_session WHERE account_id = $1 ORDER BY created_at DESC LIMIT 1",
        &[account_id],
    )
    .await
}

/// The rows each session close found of its session, in close order.
fn rows_at_close(closer: &CommitProbingCloser) -> Vec<i64> {
    let seen = closer.seen_at_close();
    seen.into_iter().map(|(_, rows)| rows).collect()
}

/// **Login closes an evicted session only once the eviction has committed.**
/// A client told 4001 rechecks its session straight away; closed inside the
/// transaction, the evicted row would still be there and the recheck would
/// read "valid".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_closes_an_evicted_session_after_the_eviction_commits() {
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let mut state = build_state(pool.clone(), hasher, audit, None, None);
    let closer = CommitProbingCloser::new(&pool);
    state.connection_closer = Arc::<CommitProbingCloser>::clone(&closer);

    let logins = usize::try_from(DEFAULT_MAX_SESSIONS).expect("cap fits usize") + 1;
    for _ in 0..logins {
        let response = call_login(&state, Some("9.9.9.9"), "alice", "correct-password").await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(
        rows_at_close(&closer),
        [0],
        "one close, for a row already gone when it ran"
    );
}

/// **A login whose commit step fails still closes the sessions its cap
/// evicted.** The commit may have landed the eviction (its answer lost), and a
/// connection left open on an evicted session never rechecks it. Here the
/// server refused the commit, so the close finds the evicted row still there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "postgres-only: a plpgsql trigger"]
async fn login_failed_commit_closes_the_evicted_session_anyway() {
    let pool = fresh_postgres_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let mut state = build_state(pool.clone(), hasher, audit, None, None);
    let closer = CommitProbingCloser::new(&pool);
    state.connection_closer = Arc::<CommitProbingCloser>::clone(&closer);

    let cap = usize::try_from(DEFAULT_MAX_SESSIONS).expect("cap fits usize");
    for _ in 0..cap {
        let response = call_login(&state, Some("9.9.9.9"), "alice", "correct-password").await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert!(rows_at_close(&closer).is_empty(), "nothing evicted yet");
    // a deferred trigger on the eviction's DELETE: every statement passes, the
    // `COMMIT` fails
    execute_sql(
        &pool,
        "CREATE FUNCTION refuse_commit() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'injected commit fault'; END $$; \
         CREATE CONSTRAINT TRIGGER refuse_commit AFTER DELETE ON auth_session \
         DEFERRABLE INITIALLY DEFERRED \
         FOR EACH ROW EXECUTE FUNCTION refuse_commit();",
        &[],
    )
    .await;

    let response = call_login(&state, Some("9.9.9.9"), "alice", "correct-password").await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        rows_at_close(&closer),
        [1],
        "one close, for the evicted row the refused commit left in place"
    );
}

/// **The session cap returns exactly the ids it evicted** — the oldest token
/// hashes past `max_sessions`, nothing else — since login closes the live
/// connections of each hash it returns. A second pass over a capped account
/// evicts and returns nothing; another account's sessions are never counted.
#[tokio::test]
async fn enforce_limit_returns_exactly_the_evicted_session_ids() {
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let bob_id = seed_account_with_hash(&pool, "bob", "stored-hash-bob").await;
    let client = pool.get().await.expect("pool.get");

    // Oldest first, with explicit `created_at`s so the order is the test's.
    let sessions = [
        ("session_0", alice_id),
        ("session_1", alice_id),
        ("session_2", alice_id),
        ("session_3", alice_id),
        ("session_bob", bob_id),
    ];
    for (i, (id, owner)) in sessions.iter().enumerate() {
        let minutes_ago = 10 - i32::try_from(i).unwrap();
        client
            .execute(
                "INSERT INTO auth_session (id, account_id, created_at, expires_at)
                 VALUES ($1, $2, NOW() - make_interval(mins => $3), NOW() + INTERVAL '1 day')",
                &[id, owner, &minutes_ago],
            )
            .await
            .expect("seed session");
    }

    // alice's newest stands in for the session the login just made
    let mut evicted = query_session_enforce_limit(&client, &alice_id, "session_3", 2)
        .await
        .expect("enforce limit");
    evicted.sort();
    assert_eq!(
        evicted,
        ["session_0", "session_1"],
        "the two oldest of four, and only them"
    );

    let again = query_session_enforce_limit(&client, &alice_id, "session_3", 2)
        .await
        .expect("enforce limit again");
    assert!(
        again.is_empty(),
        "a capped account evicts nothing: {again:?}"
    );

    let surviving: Vec<String> = client
        .query("SELECT id FROM auth_session ORDER BY id", &[])
        .await
        .expect("survivors")
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(surviving, ["session_2", "session_3", "session_bob"]);
}

/// **A login at the default cap answers a live session.** Sessions created an
/// hour ahead stand in for logins whose transactions began after this one's
/// but took the account lock before it: newest-first ordering alone would
/// evict the session this login answers with.
#[tokio::test]
async fn a_login_at_the_cap_answers_a_live_session() {
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let client = pool.get().await.expect("pool.get");
    let mut seeded = Vec::new();
    for i in 0..DEFAULT_MAX_SESSIONS {
        let id = format!("ahead_{i:02}");
        let seconds_ahead = 3600 + i32::try_from(i).unwrap();
        client
            .execute(
                "INSERT INTO auth_session (id, account_id, created_at, expires_at)
                 VALUES ($1, $2, NOW() + make_interval(secs => $3), NOW() + INTERVAL '1 day')",
                &[&id, &alice_id, &f64::from(seconds_ahead)],
            )
            .await
            .expect("seed session");
        seeded.push(id);
    }
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let response = call_login(&state, None, "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("set-cookie");
    let pair = set_cookie.split(';').next().expect("cookie pair");
    let mut request_headers = HeaderMap::new();
    request_headers.insert(axum::http::header::COOKIE, pair.parse().unwrap());
    let fuz_auth::SessionCookieRead::Valid(cookie) = fuz_auth::parse_session_from_cookies(
        &request_headers,
        &state.gate.keyring,
        state.gate.session_cookie_name,
    ) else {
        panic!("the login's cookie must verify");
    };
    let minted = fuz_auth::hash_session_token(&cookie.token);

    let surviving: Vec<String> = client
        .query(
            "SELECT id FROM auth_session WHERE account_id = $1",
            &[&alice_id],
        )
        .await
        .expect("survivors")
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(
        surviving.len(),
        usize::try_from(DEFAULT_MAX_SESSIONS).unwrap()
    );
    assert!(
        surviving.iter().any(|id| id == minted.as_str()),
        "the minted session survives"
    );
    assert!(
        !surviving.contains(&seeded[0]),
        "the oldest seeded session is evicted"
    );
}

/// **The session cap never evicts the session just minted.** `created_at` is
/// the transaction's start, so a login whose transaction began before others'
/// but took the account lock after them carries the oldest timestamp;
/// newest-first ordering alone would evict the session it answers with.
#[tokio::test]
async fn enforce_limit_never_evicts_the_minted_session() {
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let client = pool.get().await.expect("pool.get");

    // the minted session is the oldest; three committed since
    for (id, minutes_ago) in [
        ("minted", 10_i32),
        ("older", 9),
        ("newer", 8),
        ("newest", 7),
    ] {
        client
            .execute(
                "INSERT INTO auth_session (id, account_id, created_at, expires_at)
                 VALUES ($1, $2, NOW() - make_interval(mins => $3), NOW() + INTERVAL '1 day')",
                &[&id, &alice_id, &minutes_ago],
            )
            .await
            .expect("seed session");
    }

    let evicted = query_session_enforce_limit(&client, &alice_id, "minted", 3)
        .await
        .expect("enforce limit");
    assert_eq!(
        evicted,
        ["older"],
        "the oldest of the others, not the minted session"
    );

    let surviving: Vec<String> = client
        .query("SELECT id FROM auth_session ORDER BY created_at DESC", &[])
        .await
        .expect("survivors")
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(surviving, ["newest", "newer", "minted"]);
}

// -- Rate-limit fast path ---------------------------------------------------

#[tokio::test]
async fn login_rate_limited_short_circuits_before_verify() {
    // An exhausted IP bucket returns 429 *before* any DB lookup or `verify`
    // runs — the work-amplification guard. Assert 429 and that the recording
    // hasher saw zero verify calls.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, verify_hashes) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let ip_limiter = Arc::new(RateLimiter::new(RateLimiterOptions {
        max_attempts: 1,
        window_ms: 60_000,
        max_keys: None,
    }));
    ip_limiter.record("10.0.0.5"); // burn the bucket
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        Some(Arc::clone(&ip_limiter)),
        None,
    );

    let response = call_login(&state, Some("10.0.0.5"), "alice", "correct-password").await;

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        verify_hashes.lock().unwrap().is_empty(),
        "rate-limited request must not reach the password verify"
    );
}

/// A state over `pool` whose only limiter is the spine's login-success bound,
/// and that limiter.
fn success_limited_state(
    pool: &Pool,
    hasher: Arc<dyn PasswordHasher>,
) -> (AccountRouteState, Arc<RateLimiter>) {
    let limiter = Arc::new(RateLimiter::new(DEFAULT_LOGIN_SUCCESS_RATE_LIMIT));
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = AccountRouteState {
        login_success_rate_limiter: Some(Arc::clone(&limiter)),
        ..build_state(pool.clone(), hasher, audit, None, None)
    };
    (state, limiter)
}

async fn login_audit_row_count(pool: &Pool) -> i64 {
    query_scalar(
        pool,
        "SELECT count(*) FROM audit_log WHERE event_type = 'login'",
        &[],
    )
    .await
}

#[tokio::test]
async fn login_success_past_the_success_bound_is_a_429_with_retry_after() {
    // The bound's every success mints; the one past it answers the login 429,
    // with `Retry-After`, before the verify and with no audit row.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, verify_hashes) = RecordingHasher::new("correct-password");
    let (state, _) = success_limited_state(&pool, hasher);

    for attempt in 0..DEFAULT_LOGIN_SUCCESS_RATE_LIMIT.max_attempts {
        let response = call_login(&state, Some("10.0.0.40"), "alice", "correct-password").await;
        assert_eq!(response.status(), StatusCode::OK, "success {attempt}");
    }
    let verified = verify_hashes.lock().unwrap().len();
    let audited = login_audit_row_count(&pool).await;

    let response = call_login(&state, Some("10.0.0.40"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = response
        .headers()
        .get(RETRY_AFTER)
        .expect("a Retry-After header")
        .to_str()
        .unwrap()
        .parse()
        .expect("Retry-After in seconds");
    assert!(retry_after > 0, "{retry_after}");
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert_eq!(
        verify_hashes.lock().unwrap().len(),
        verified,
        "the 429 answers before the verify"
    );
    assert_eq!(
        login_audit_row_count(&pool).await,
        audited,
        "the 429 writes no audit row"
    );
}

#[tokio::test]
async fn login_wrong_password_does_not_charge_the_success_bucket() {
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let (state, limiter) = success_limited_state(&pool, hasher);

    // one short of the bound, so a single charge would fill it
    let key = alice_id.to_string();
    for _ in 0..DEFAULT_LOGIN_SUCCESS_RATE_LIMIT.max_attempts - 1 {
        limiter.record(&key);
    }
    for _ in 0..3 {
        let response = call_login(&state, Some("10.0.0.41"), "alice", "wrong-password").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(
        limiter.check(&key).is_allowed(),
        "a wrong password must not charge the success bucket"
    );
    let response = call_login(&state, Some("10.0.0.41"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !limiter.check(&key).is_allowed(),
        "the success charged the last slot"
    );
}

#[tokio::test]
async fn login_wrong_password_against_a_full_success_bucket_is_a_429() {
    // A full success bucket answers every login for the account with the 429,
    // a wrong password included — before the verify, so it charges no failure
    // bucket and writes no audit row.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, verify_hashes) = RecordingHasher::new("correct-password");
    let (state, limiter) = success_limited_state(&pool, hasher);
    let account_limiter = limiter_of(1);
    let state = AccountRouteState {
        login_account_rate_limiter: Some(Arc::clone(&account_limiter)),
        ..state
    };
    let key = alice_id.to_string();
    for _ in 0..DEFAULT_LOGIN_SUCCESS_RATE_LIMIT.max_attempts {
        limiter.record(&key);
    }

    let response = call_login(&state, Some("10.0.0.42"), "alice", "wrong-password").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().get(RETRY_AFTER).is_some());
    assert!(verify_hashes.lock().unwrap().is_empty());
    assert!(
        account_limiter
            .check(&login_account_rate_key(alice_id))
            .is_allowed(),
        "the 429 charges no failure bucket"
    );
    assert_eq!(login_audit_row_count(&pool).await, 0);
}

/// A [`PasswordHasher`] that accepts every password, and rewrites the
/// account's stored hash while it verifies — so the mint's lock finds the
/// account changed under it (`query_account_lock_verified` false).
struct ChangingHasher {
    pool: Pool,
}

impl PasswordHasher for ChangingHasher {
    fn hash(
        &self,
        _password: String,
    ) -> BoxFuture<'static, Result<HashedPassword, PasswordHashError>> {
        async move { Ok(HashedPassword::new("changing-hash".to_owned())) }.boxed()
    }

    fn verify(
        &self,
        _password: String,
        _hash: String,
    ) -> BoxFuture<'static, Result<bool, fuz_auth::PasswordWorkBusy>> {
        let pool = self.pool.clone();
        async move {
            execute_sql(
                &pool,
                "UPDATE account SET password_hash = 'changed-mid-verify'",
                &[],
            )
            .await;
            Ok(true)
        }
        .boxed()
    }

    fn dummy_hash(&self) -> &'static str {
        DUMMY_HASH_SENTINEL
    }
}

#[tokio::test]
async fn login_unknown_account_reserves_nothing_on_the_success_bucket() {
    // A success limiter that refuses every reservation: an unknown account's
    // login reaches its 401, so it reserved nothing there.
    let pool = fresh_db().await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = AccountRouteState {
        login_success_rate_limiter: Some(limiter_of(0)),
        login_fail_floor_ms: 0,
        login_fail_jitter_ms: 0,
        ..build_state(pool.clone(), hasher, audit, None, None)
    };
    let response = call_login(&state, Some("10.0.0.43"), "nobody", "any-password").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_success_429_gives_back_the_ip_and_account_reservations() {
    // Both failure buckets admit one attempt: were either reservation kept or
    // charged by the success bucket's 429, the next check would be refused.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let (state, limiter) = success_limited_state(&pool, hasher);
    let ip_limiter = limiter_of(1);
    let account_limiter = limiter_of(1);
    let state = AccountRouteState {
        login_ip_rate_limiter: Some(Arc::clone(&ip_limiter)),
        login_account_rate_limiter: Some(Arc::clone(&account_limiter)),
        ..state
    };
    let key = alice_id.to_string();
    for _ in 0..DEFAULT_LOGIN_SUCCESS_RATE_LIMIT.max_attempts {
        limiter.record(&key);
    }

    let response = call_login(&state, Some("10.0.0.44"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        ip_limiter.check("10.0.0.44").is_allowed(),
        "the IP slot is back"
    );
    assert!(
        account_limiter
            .check(&login_account_rate_key(alice_id))
            .is_allowed(),
        "the account slot is back"
    );
}

#[tokio::test]
async fn login_success_charges_the_success_bucket_alone_and_resets_the_account_bucket() {
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let ip_limiter = limiter_of(1);
    let account_limiter = limiter_of(3);
    let success_limiter = limiter_of(1);
    let key = alice_id.to_string();
    account_limiter.record(&login_account_rate_key(alice_id));
    account_limiter.record(&login_account_rate_key(alice_id));
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = AccountRouteState {
        login_success_rate_limiter: Some(Arc::clone(&success_limiter)),
        ..build_state(
            pool.clone(),
            hasher,
            audit,
            Some(Arc::clone(&ip_limiter)),
            Some(Arc::clone(&account_limiter)),
        )
    };

    let response = call_login(&state, Some("10.0.0.45"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !success_limiter.check(&key).is_allowed(),
        "the success bucket is charged"
    );
    assert!(
        ip_limiter.check("10.0.0.45").is_allowed(),
        "the IP bucket is not"
    );
    account_limiter.record(&login_account_rate_key(alice_id));
    account_limiter.record(&login_account_rate_key(alice_id));
    assert!(
        account_limiter
            .check(&login_account_rate_key(alice_id))
            .is_allowed(),
        "the account bucket was reset (else 2 pre + 2 post >= 3)"
    );
}

#[tokio::test]
async fn login_burst_of_correct_logins_mints_at_most_the_success_cap() {
    // Reservations count while in flight, so a concurrent burst can't all pass
    // before any records: of twice the cap, the cap mints and the rest 429.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let success_limiter = limiter_of(3);
    let state = AccountRouteState {
        login_success_rate_limiter: Some(Arc::clone(&success_limiter)),
        ..build_state(pool.clone(), hasher, audit, None, None)
    };

    let responses = futures::future::join_all(
        (0..6).map(|_| call_login(&state, Some("10.0.0.46"), "alice", "correct-password")),
    )
    .await;
    let count = |status| responses.iter().filter(|r| r.status() == status).count();
    assert_eq!(
        (count(StatusCode::OK), count(StatusCode::TOO_MANY_REQUESTS)),
        (3, 3)
    );
    assert!(!success_limiter.check(&alice_id.to_string()).is_allowed());
}

#[tokio::test]
async fn login_refused_on_a_changed_account_leaves_the_success_bucket_uncharged() {
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let success_limiter = limiter_of(1);
    let state = AccountRouteState {
        login_success_rate_limiter: Some(Arc::clone(&success_limiter)),
        login_fail_floor_ms: 0,
        login_fail_jitter_ms: 0,
        ..build_state(
            pool.clone(),
            Arc::new(ChangingHasher { pool: pool.clone() }),
            audit,
            None,
            None,
        )
    };

    let response = call_login(&state, Some("10.0.0.47"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        success_limiter.check(&alice_id.to_string()).is_allowed(),
        "a refused mint must not charge the success bucket"
    );
}

#[tokio::test]
async fn login_mint_failure_leaves_the_success_bucket_uncharged() {
    // The account resolves and the password verifies, so the request reaches
    // the session insert — into a table that is gone: the flat 500.
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let success_limiter = limiter_of(1);
    let state = AccountRouteState {
        login_success_rate_limiter: Some(Arc::clone(&success_limiter)),
        ..build_state(pool.clone(), hasher, audit, None, None)
    };
    execute_sql(
        &pool,
        "ALTER TABLE auth_session RENAME TO auth_session_gone",
        &[],
    )
    .await;

    let response = call_login(&state, Some("10.0.0.48"), "alice", "correct-password").await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        success_limiter.check(&alice_id.to_string()).is_allowed(),
        "a failed mint must not charge the success bucket"
    );
}

/// Run `2 × max` concurrent wrong-password logins as alice and count the
/// 401s and 429s.
async fn burst_of_wrong_logins(state: &AccountRouteState, max: u32) -> (usize, usize) {
    let responses = futures::future::join_all(
        (0..max * 2).map(|_| call_login(state, Some("10.0.0.9"), "alice", "wrong-password")),
    )
    .await;
    let count = |status| responses.iter().filter(|r| r.status() == status).count();
    (
        count(StatusCode::UNAUTHORIZED),
        count(StatusCode::TOO_MANY_REQUESTS),
    )
}

fn limiter_of(max_attempts: u32) -> Arc<RateLimiter> {
    Arc::new(RateLimiter::new(RateLimiterOptions {
        max_attempts,
        window_ms: 60_000,
        max_keys: None,
    }))
}

#[tokio::test]
async fn login_burst_gets_at_most_the_ip_cap_past_the_limiter() {
    // Every attempt of a concurrent burst would pass a check made before the
    // lookup; the reservation counts each one in flight, so the burst gets
    // exactly the cap through and the rest are refused.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let ip_limiter = limiter_of(3);
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        Some(Arc::clone(&ip_limiter)),
        None,
    );

    assert_eq!(burst_of_wrong_logins(&state, 3).await, (3, 3));
}

#[tokio::test]
async fn login_burst_gets_at_most_the_account_cap_past_the_limiter() {
    let pool = fresh_db().await;
    let alice_id = seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let account_limiter = limiter_of(3);
    let state = build_state(
        pool.clone(),
        hasher,
        audit,
        None,
        Some(Arc::clone(&account_limiter)),
    );

    assert_eq!(burst_of_wrong_logins(&state, 3).await, (3, 3));
    assert!(
        !account_limiter
            .check(&login_account_rate_key(alice_id))
            .is_allowed()
    );
}

// -- Denial timing floor ----------------------------------------------------
//
// The dummy-hash equalization above closes the dominant Argon2 oracle, but the
// residual DB-presence + verify delta between "no such account" and "account
// exists, wrong password" is still a (sub-ms) timing signal. Both 401 paths
// converge through one `wait_for_deadline` site in `account_login`, so each
// elapses at least `floor - jitter`, masking that delta. These pin the
// *observable* floor end-to-end — the Rust twin of `fuz_app`'s
// `login_timing.db.test.ts` §"login denial timing floor" — where the
// `timing.rs` unit tests pin only the `max(work, floor)` mechanism under a
// paused clock. The `RecordingHasher` is near-instant, so the handler work is
// far below the floor and the observed time is dominated by it.
// `login_zero_floor_401_does_not_wait` pins the other direction: the floor is
// the configured `AccountRouteState::login_fail_floor_ms`, so `0` disables it.

/// Lower bound for a floored 401. The smallest possible deadline is
/// `floor - jitter`; subtract a small slack for measurement/scheduling
/// granularity. The bound stays far above the few ms a floorless 401 would
/// take, so it cleanly proves the floor engaged rather than just measuring noise.
const fn floor_lower_bound() -> std::time::Duration {
    let min_ms = DEFAULT_LOGIN_FAIL_FLOOR_MS
        .saturating_sub(DEFAULT_LOGIN_FAIL_JITTER_MS)
        .saturating_sub(15);
    std::time::Duration::from_millis(min_ms)
}

#[tokio::test]
async fn login_missing_account_401_takes_at_least_the_floor() {
    // The cheap not-found path (`verify` against the dummy hash, no further DB
    // work) must still elapse the floor, so it can't be distinguished from the
    // expensive found-wrong-password sibling below.
    let pool = fresh_db().await;
    let (hasher, _) = RecordingHasher::new("unused");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let t0 = std::time::Instant::now();
    let response = call_login(&state, Some("1.2.3.4"), "ghost-floor", "any-password-123").await;
    let elapsed = t0.elapsed();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        elapsed >= floor_lower_bound(),
        "missing-account 401 elapsed {elapsed:?}, expected >= {:?} \
         (floor {DEFAULT_LOGIN_FAIL_FLOOR_MS}ms ± {DEFAULT_LOGIN_FAIL_JITTER_MS}ms)",
        floor_lower_bound()
    );
}

#[tokio::test]
async fn login_wrong_password_401_takes_at_least_the_floor() {
    // The expensive sibling: an existing account verified against its real
    // stored hash. Same convergence site, same floor — that's what masks the
    // present-vs-absent delta.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = build_state(pool.clone(), hasher, audit, None, None);

    let t0 = std::time::Instant::now();
    let response = call_login(&state, Some("1.2.3.4"), "alice", "wrong-password").await;
    let elapsed = t0.elapsed();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        elapsed >= floor_lower_bound(),
        "wrong-password 401 elapsed {elapsed:?}, expected >= {:?} \
         (floor {DEFAULT_LOGIN_FAIL_FLOOR_MS}ms ± {DEFAULT_LOGIN_FAIL_JITTER_MS}ms)",
        floor_lower_bound()
    );
}

#[tokio::test]
async fn login_zero_floor_401_does_not_wait() {
    // The floor is read from `AccountRouteState`, not the constants: test
    // binaries (the spine stub) pass `0` so denied logins answer at once. A
    // handler that ignored the field would still sleep the default floor here.
    let pool = fresh_db().await;
    seed_account_with_hash(&pool, "alice", "stored-hash-alice").await;
    let (hasher, _) = RecordingHasher::new("correct-password");
    let audit = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let state = AccountRouteState {
        login_fail_floor_ms: 0,
        login_fail_jitter_ms: 0,
        ..build_state(pool.clone(), hasher, audit, None, None)
    };

    for (username, password) in [
        ("ghost-floor", "any-password-123"),
        ("alice", "wrong-password"),
    ] {
        let t0 = std::time::Instant::now();
        let response = call_login(&state, Some("1.2.3.4"), username, password).await;
        let elapsed = t0.elapsed();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            elapsed < floor_lower_bound(),
            "{username} 401 with a zero floor elapsed {elapsed:?}, expected < {:?} \
             (the default floor must not apply)",
            floor_lower_bound()
        );
    }
}
