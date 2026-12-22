//! The request and the response of an in-process router test.
//!
//! Sending is `fuz_http`'s: `GatedRouter::send_for_testing`, whose
//! `test_router_access` feature only a test target may enable, so no helper
//! here takes the router.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a test harness: a body that doesn't read or parse panics loudly, and the in-tests carve-out doesn't reach a library module"
)]

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderName, Request, Response, StatusCode};
use serde_json::{Value, json};

/// A JSON-RPC `POST` of `method` with `params` to `/api/rpc`, id `1`.
///
/// `headers` go beside its `Content-Type`, and nothing is added to them: a
/// caller who presents a cookie from a page names the `Origin` too, and one
/// who presents a bearer token leaves it out (the bearer leg refuses a
/// browser's request).
///
/// # Panics
///
/// When a header's value can't be written.
#[must_use]
pub fn rpc_request(headers: &[(HeaderName, &str)], method: &str, params: &Value) -> Request<Body> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let mut builder = Request::post("/api/rpc").header(CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(name, *value);
    }
    builder
        .body(Body::from(body.to_string()))
        .expect("the request builds")
}

/// A response's status and its whole body as text.
///
/// # Panics
///
/// When the body fails to read or isn't UTF-8.
pub async fn response_text(response: Response<impl Into<Body>>) -> (StatusCode, String) {
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body.into(), usize::MAX)
        .await
        .expect("the response body reads");
    let text = String::from_utf8(bytes.to_vec()).expect("the response body is UTF-8");
    (parts.status, text)
}

/// A response's status and its whole body as JSON.
///
/// # Panics
///
/// When the body fails to read or isn't JSON, printing it.
pub async fn response_json(response: Response<impl Into<Body>>) -> (StatusCode, Value) {
    let (status, text) = response_text(response).await;
    let value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{status}, and a body that isn't JSON ({e}): {text}"));
    (status, value)
}
