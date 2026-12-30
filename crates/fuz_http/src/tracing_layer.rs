//! Request tracing — thin wrapper over `tower_http::trace::TraceLayer`.
//!
//! One factory, so every composed router has the same tracing posture: one
//! access-log line per request at `info`, carrying method + path + status +
//! latency. The path is without its query, which holds the params of an RPC
//! `GET`: a search term, an email. As in the TS twin's request log.
//!
//! ## Level posture
//!
//! `tower_http` emits up to four events per request — span-open
//! (`make_span`), `on_request` ("started processing request"),
//! `on_response` (status + latency), and `on_failure` for a response its
//! classifier calls a failure (a 5xx, or an error from the inner service).
//! The response line is the useful access-log heartbeat; the request line
//! carries nothing the span + response don't, so it sits at `debug` to
//! avoid 3× the volume for no information. The span stays at `info` so the
//! response line keeps its method + path fields when the subscriber filters
//! at `info` — a span below the active filter is disabled and its fields
//! drop off the response event.
//!
//! The failure line sits at `warn`, not `tower_http`'s `error`: a 5xx is
//! the status of an answer, and a designed one (`service_unavailable`, a
//! refused bootstrap's 500) is no fault. On the spine, whatever made an
//! undesigned one logs its own `error` where it happened
//! (`internal_error_with_source`, the panic catcher), so `error` stays the
//! line that needs a look — as in the TS twin, whose request log is no error
//! either. A consumer's handler that answers a 5xx of its own logs whatever
//! it logs; with this layer's line at `warn`, an undesigned one it doesn't
//! log reaches no `error` line.
//!
//! [`crate::compose_stack`] wraps the whole router in it, outermost, when
//! [`StackOptions::request_tracing`](crate::StackOptions::request_tracing) is
//! set (the [`StackOptions::without_backend`](crate::StackOptions::without_backend) default).
//! The stack offers this shape or none: a consumer that wants finer control
//! (per-route levels, body capture) turns the option off and layers its own
//! `TraceLayer` on its route groups' routers — inside the gates there, so it
//! does not see their refusals.

use axum::body::Body;
use axum::http::Request;
use tower_http::trace::HttpMakeClassifier;
use tower_http::trace::{
    DefaultOnBodyChunk, DefaultOnEos, DefaultOnFailure, DefaultOnRequest, DefaultOnResponse,
    TraceLayer,
};
use tracing::{Level, Span};

/// The span of one request: `tower_http`'s own (`DefaultMakeSpan`), with the
/// path in place of the URI, whose query it would log. At `info`, so the fields
/// survive an `info` filter, and under `tower_http`'s target, so one filter on
/// it takes the span with the events inside.
fn make_request_span(request: &Request<Body>) -> Span {
    tracing::info_span!(
        target: "tower_http::trace::make_span",
        "request",
        method = %request.method(),
        path = %request.uri().path(),
        version = ?request.version(),
    )
}

/// [`make_request_span`]'s type, which the layer's own type names.
type MakeRequestSpan = fn(&Request<Body>) -> Span;

/// Build a tower layer that logs one access-log line per request at
/// `info`.
///
/// The span ([`make_request_span`]) is closed with the response status +
/// latency at `info`. The redundant "started processing request" event sits at
/// `debug` — enable it with `RUST_LOG=tower_http=debug` when tracing a request's
/// full lifecycle — and a failed response's line (a 5xx) at `warn` (§ Level
/// posture).
#[must_use]
pub(crate) fn request_tracing_layer() -> TraceLayer<
    HttpMakeClassifier,
    MakeRequestSpan,
    DefaultOnRequest,
    DefaultOnResponse,
    DefaultOnBodyChunk,
    DefaultOnEos,
    DefaultOnFailure,
> {
    let make_span: MakeRequestSpan = make_request_span;
    TraceLayer::new_for_http()
        .make_span_with(make_span)
        .on_request(DefaultOnRequest::new().level(Level::DEBUG))
        .on_response(DefaultOnResponse::new().level(Level::INFO))
        .on_failure(DefaultOnFailure::new().level(Level::WARN))
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::routing::get;
    use tower::ServiceExt as _;

    use super::*;

    /// The response line's span has the method and the path, and nothing logged
    /// for the request holds its query.
    #[tokio::test]
    async fn a_request_is_logged_without_its_query() {
        let router = Router::new()
            .route("/find", get(|| async { "ok" }))
            .layer(request_tracing_layer());
        for uri in [
            "/find?email=someone%40b.fuz.dev",
            "/find?q=someone?two&x=/three",
            "http://app.fuz.dev/find?q=someone",
        ] {
            let log = fuz_testing::LogCapture::start();
            let request = Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("the request builds");
            router
                .clone()
                .oneshot(request)
                .await
                .expect("the router answers");
            let responses = log.at(Level::INFO);
            assert_eq!(responses.len(), 1, "{uri}: {responses:#?}");
            let span = responses[0].span("request").expect("the request's span");
            assert_eq!(span.field("method"), Some("GET"), "{uri}");
            assert_eq!(span.field("path"), Some("/find"), "{uri}");
            let everything = format!("{:?}", log.events());
            assert!(!everything.contains("someone"), "{uri}: {everything}");
        }
    }
}
