//! The account REST routers announce every rate limiter left `None`: the ones
//! the mode leaves off, and one a route state sets to `None` by hand under
//! `Enforced` — which only the router's own check surfaces.
//!
//! Its own test binary, so the subscriber it installs is this process's
//! alone: no other test's thread can cache the warning callsite's interest
//! before the subscriber exists.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;

use fuz_actions::server::{AppBackend, AppBackendSpec, BrowserGateSpec};
use fuz_auth::{AccountRouteState, RateLimiterMode};
use fuz_testing::{LogCapture, TestAppBackendOptions};

const SPEC: AppBackendSpec = AppBackendSpec {
    session_cookie_name: "__Host-none_limiter_test_session",
    migration_namespaces: &[],
    expected_schema_json: None,
    audit_sse: None,
    browser_gates: BrowserGateSpec::DEFAULT,
};

/// An inert core, its limiters built through `rate_limiters`.
fn backend(rate_limiters: RateLimiterMode) -> AppBackend {
    fuz_testing::test_app_backend(
        &SPEC,
        TestAppBackendOptions {
            rate_limiters,
            ..TestAppBackendOptions::inert(
                fuz_http::AllowedOrigins::parse("http://localhost")
                    .expect("the test allowlist parses"),
            )
        },
    )
}

/// The warnings logged since the last call that name a `None` limiter — not
/// the once-per-process banner's own line, which only a process's first
/// `None` logs.
fn none_limiter_warnings(log: &LogCapture) -> Vec<String> {
    log.take_at(tracing::Level::WARN)
        .into_iter()
        .map(|event| event.message)
        .filter(|message| message.ends_with("rate limiter disabled (None)"))
        .collect()
}

#[test]
fn the_auth_rest_routers_announce_each_none_limiter() {
    let log = LogCapture::start();

    let enforced = backend(RateLimiterMode::Enforced);
    let _router = enforced
        .auth_rest_routes(enforced.auth_gate())
        .into_router();
    assert_eq!(none_limiter_warnings(&log), Vec::<String>::new());

    let disabled = backend(RateLimiterMode::DisabledForTesting);
    let _router = disabled
        .auth_rest_routes(disabled.auth_gate())
        .into_router();
    assert_eq!(
        none_limiter_warnings(&log),
        [
            "login IP rate limiter disabled (None)",
            "login account rate limiter disabled (None)",
            "login success rate limiter disabled (None)",
            "bootstrap IP rate limiter disabled (None)",
            "signup IP rate limiter disabled (None)",
            "signup account rate limiter disabled (None)",
        ]
    );

    let gate = enforced.auth_gate();
    let _router = fuz_auth::account_router(AccountRouteState {
        login_success_rate_limiter: None,
        ..enforced.account_route_state(gate.clone())
    });
    let mut signup = enforced.signup_route_state(gate.clone());
    Arc::get_mut(&mut signup.options)
        .expect("the options are the state's alone")
        .signup_account_rate_limiter = None;
    let _router = fuz_auth::signup_routes::signup_router(signup);
    let mut bootstrap = enforced.bootstrap_route_state(gate);
    Arc::get_mut(&mut bootstrap.options)
        .expect("the options are the state's alone")
        .bootstrap_ip_rate_limiter = None;
    let _router = fuz_auth::bootstrap_routes::bootstrap_router(bootstrap);
    assert_eq!(
        none_limiter_warnings(&log),
        [
            "login success rate limiter disabled (None)",
            "signup account rate limiter disabled (None)",
            "bootstrap IP rate limiter disabled (None)",
        ]
    );
}
