//! The composition root — one function that turns a server's route groups
//! into the router it serves, every request gated in one fixed order.
//!
//! A consumer hands [`compose_stack`] its routes split into [`RouteGroup`]s,
//! a fallback group for everything unrouted, and the [`StackOptions`] every
//! group shares. The stack owns the order and the defaults; a group chooses
//! its body cap, whether it refuses CORS-simple requests, and, by an explicit
//! named carve-out, whether the origin check applies.
//!
//! ## The order
//!
//! Outermost first — the order a request meets the layers:
//!
//! ```text
//! request_tracing_layer (optional, the whole router)
//!   → catch_panic (the whole router)
//!   → `Allow` kept only on a `405` (the whole router)
//!   → per group: body cap → host_layer (on by default) → origin_layer
//!       → cookie_clear_layer (optional, with the origin check)
//!       → simple_request_layer (optional, per group) → client_ip_middleware
//!       → handler
//! ```
//!
//! **The body cap sits outside the origin check in every group**, so a
//! request that declares a `Content-Length` over its group's cap answers
//! `413` whatever else is wrong with it — a foreign `Origin` included. That
//! has to be per group: one outer cap sized to the largest group, with
//! tighter caps inside, would put each tighter cap inside the origin check
//! and answer such a request `403`. A group whose handler owns its cap
//! ([`BodyCap::HandlerOwned`]) has no cap layer, so there a refusal on the
//! headers comes first.
//!
//! Tracing wraps everything, so a refusal from any layer below is logged like
//! any other response. `client_ip_middleware` sits innermost: no layer above
//! it reads the `ClientIp` extension, and every handler gets it.
//!
//! ## A panic answers 500
//!
//! A panic anywhere below the tracing layer — a handler, a gate, the
//! fallback — is caught and answered with the generic
//! [`internal_error_response`] (`500 {"error":"internal_error"}`), the
//! panic message logged at `error`; the connection and the process go on.
//! It needs the binary built with `panic = "unwind"` (under `abort` the
//! process dies before anything can catch), so every production spine
//! server's release profile unwinds (this workspace's `testing_spine_stub`
//! keeps the workspace's `abort`; a stub panic fails the harness loudly).
//!
//! The TS twin answers an unhandled throw in a REST handler with this body.
//! Its JSON-RPC dispatcher answers a `-32603` envelope instead; the layer
//! sees no request — not the route kind, not the call's `id` — so here a
//! JSON-RPC route gets the flat body too, at the same `500`.
//!
//! Not covered: a panic after the response head has gone out (while a
//! streamed body is polled) or in a task the handler spawned — a WebSocket
//! or SSE connection's task after the upgrade. Under unwind it ends that
//! task, or that connection, and nothing else.
//!
//! ## The origin check covers every path
//!
//! Every group, the fallback included, is checked unless it carries an
//! [`OriginScope::CarvedOut`] with a stated reason — the one way to take a
//! group out, and greppable as `origin_carve_out(`. A request with no
//! `Origin` passes the check ([`AllowedOrigins::allows_request_origin`]), so probes,
//! CLI clients and server-to-server callers are unaffected by the default;
//! what it refuses is a browser page from a foreign origin, on any path.
//!
//! ## A method a path doesn't serve answers 405
//!
//! Every group's routed paths answer a method they don't serve with
//! [`method_not_allowed_response`] (`405 {"error":"method_not_allowed"}`) and
//! axum's `Allow` header listing the path's methods (`HEAD` wherever `GET`
//! is), installed as the group's method fallback before its layers, so the
//! answer passes the group's gates — the body cap, the host gate, the origin
//! check and the cookie clear — like any other. It comes ahead of
//! authentication, which runs in the handlers. A route with a method fallback
//! of its own keeps it. The TS twin answers the same from its unmatched-route
//! handler.
//!
//! axum writes the path's `Allow` on whatever that layered fallback answers,
//! so a gate's refusal of an unserved method (the origin check's or the host
//! gate's `403`, the cap's `413`) would carry it too. The composed router
//! drops `Allow` from every answer but a `405`, as on the TS twin, where only
//! the `405` is built with one; a `405` keeps its `Allow`, a handler's own
//! included.
//!
//! ## The fallback is gated
//!
//! The fallback is a [`RouteGroup`] like the others, with its own cap and
//! origin scope, mounted as the router's fallback service. Unrouted paths
//! therefore pass the same gates as routed ones: a fallback attached after
//! the layers would answer outside every gate.
//!
//! ## The composed router is closed
//!
//! [`compose_stack`] returns a [`GatedRouter`], not an `axum::Router`. It has
//! no `route`, `merge`, `fallback` or `layer`, and it is not a `tower`
//! service, so nothing can be added outside the gates after composition;
//! [`crate::serve_with_shutdown`] serves only a `GatedRouter`, so a router
//! that skipped the stack cannot be served through it.

use std::any::Any;
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{StatusCode, header};
use axum::middleware::{from_fn, from_fn_with_state, map_response};
use axum::response::Response;
use tower_http::catch_panic::CatchPanicLayer;

use crate::body_limit::body_limit_layer;
use crate::cookie_clear::{CookieClearHook, cookie_clear_layer};
use crate::host::{HostGate, host_layer};
use crate::ip_resolve::client_ip_middleware;
use crate::json_scan::refuse_special_json_keys;
use crate::lifecycle::ServeDuties;
use crate::origin::{AllowedOrigins, origin_layer};
use crate::parsed_proxy::ParsedProxy;
use crate::rest_error::{internal_error_response, method_not_allowed_response};
use crate::server_env::ALLOWED_ORIGINS_VAR;
use crate::simple_request::simple_request_layer;
use crate::tracing_layer::request_tracing_layer;

/// How a [`RouteGroup`] bounds request bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyCap {
    /// Cap request bodies at this many bytes: `body_limit_layer` outside the
    /// origin check (a declared `Content-Length` over it is a `413` before any
    /// other gate runs), plus axum's [`DefaultBodyLimit`] at the same size so a
    /// buffering extractor (`Bytes`, `Multipart`) is held to it rather
    /// than to axum's own 2 MiB default.
    ///
    /// A body with no declared length (chunked) over the cap is refused too,
    /// but which refusal it gets when a header check also applies is
    /// implementation-defined (see [`crate::body_limit`]).
    ///
    /// A handler here can't answer a `413` of its own: the cap's layer replaces
    /// any `413` from below with [`crate::payload_too_large_response`]. One that
    /// needs its own body takes [`BodyCap::HandlerOwned`].
    Bytes(usize),
    /// The group's handlers bound their bodies themselves — a streamed upload
    /// that answers its own, more informative `413`, or a body piped to a
    /// subprocess that owns its limits. No cap layer is mounted, so a refusal
    /// on the headers (a foreign `Origin`) answers before the handler's cap:
    /// the one exception to cap-first, which `reason` records.
    ///
    /// axum's 2 MiB [`DefaultBodyLimit`] still holds for any buffering
    /// extractor such a handler uses.
    HandlerOwned {
        /// Why the handler, not the stack, owns the cap.
        reason: &'static str,
    },
}

/// Whether a [`RouteGroup`] is behind the origin check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginScope {
    /// Behind the origin check — the default for every group.
    Checked,
    /// Out of the origin check, for the stated reason. Made with
    /// [`RouteGroup::origin_carve_out`].
    CarvedOut {
        /// Why the group is safe without the check — typically a stricter
        /// browser-context refusal of its own.
        reason: &'static str,
    },
}

/// A set of routes that share one body cap, one origin scope, and one
/// simple-request policy.
///
/// The router carries its own state and **no fallback of its own** — the
/// fallback is a group of its own, [`compose_stack`]'s second argument, and
/// a group router with a top-level `.fallback()` is refused at composition.
/// `name` labels the group in the boot log and in errors.
pub struct RouteGroup {
    name: &'static str,
    router: Router,
    cap: BodyCap,
    origin: OriginScope,
    refuse_simple_requests: bool,
}

impl std::fmt::Debug for RouteGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteGroup")
            .field("name", &self.name)
            .field("cap", &self.cap)
            .field("origin", &self.origin)
            .field("refuse_simple_requests", &self.refuse_simple_requests)
            .finish_non_exhaustive()
    }
}

impl RouteGroup {
    /// A group behind the origin check ([`OriginScope::Checked`]) with the
    /// given cap, admitting CORS-simple requests.
    #[must_use]
    pub const fn new(name: &'static str, router: Router, cap: BodyCap) -> Self {
        Self {
            name,
            router,
            cap,
            origin: OriginScope::Checked,
            refuse_simple_requests: false,
        }
    }

    /// Take this group out of the origin check, for the stated reason.
    ///
    /// The only way a group leaves the default. The reason is logged at boot
    /// beside the group's name, so every carve-out a server makes is visible
    /// in its startup output as well as in its source.
    #[must_use]
    pub const fn origin_carve_out(mut self, reason: &'static str) -> Self {
        self.origin = OriginScope::CarvedOut { reason };
        self
    }

    /// Refuse, with `415`, a `POST` in this group that a browser could send
    /// cross-origin without a preflight
    /// ([`crate::is_cors_simple_content_type`]).
    ///
    /// For a group whose `POST` bodies are never forms or plain text. One with
    /// a form or `multipart/form-data` upload leaves it off, and gives that
    /// route its own CSRF defense.
    #[must_use]
    pub const fn refuse_simple_requests(mut self) -> Self {
        self.refuse_simple_requests = true;
        self
    }

    /// The group's name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The group's body cap.
    #[must_use]
    pub const fn cap(&self) -> BodyCap {
        self.cap
    }

    /// The group's origin scope.
    #[must_use]
    pub const fn origin(&self) -> OriginScope {
        self.origin
    }

    /// Whether the group refuses CORS-simple requests
    /// ([`refuse_simple_requests`](Self::refuse_simple_requests)).
    #[must_use]
    pub const fn refuses_simple_requests(&self) -> bool {
        self.refuse_simple_requests
    }
}

/// What every group of a [`compose_stack`] router shares, and what serving
/// the router owes.
///
/// A spine server builds these from its backend
/// (`fuz_actions::server::AppBackend::stack_options`), so the stack's origin
/// check and the auth gate's in-handler one read the same allowlist, an
/// invalid session cookie is cleared, and the router carries the backend's
/// [`ServeDuties`]. A server with no backend (a boot-only router) uses
/// [`StackOptions::without_backend`], which sets none of the three.
#[derive(Debug, Clone)]
pub struct StackOptions {
    /// The allowlist the origin check (and, when on, the host gate) reads.
    pub allowed_origins: AllowedOrigins,
    /// The env var the allowlist was read from, which the host gate's
    /// refusal warning names. [`ALLOWED_ORIGINS_VAR`] unless the server
    /// reads its own.
    pub allowed_origins_var: &'static str,
    /// The trusted-proxy set `client_ip_middleware` resolves `X-Forwarded-For`
    /// against. Empty is the conservative setting, not a disabled one: every
    /// peer is untrusted, so the TCP peer is the client IP.
    pub trusted_proxies: Arc<Vec<ParsedProxy>>,
    /// Mount the host gate in every group — the DNS-rebinding gate (see
    /// [`crate::host`]). On by default; a server reached by names its
    /// allowlist doesn't hold (and that accepts the rebinding exposure)
    /// clears it.
    pub host_gate: bool,
    /// Log one access-log line per request, whatever answers it
    /// ([`crate::tracing_layer`]). Off for a server whose request volume would
    /// drown its log.
    pub request_tracing: bool,
    /// Clear a dead cookie on the response ([`crate::cookie_clear`]): mounted
    /// in every group behind the origin check, inside that check, the fallback
    /// included. `None` mounts nothing; a spine server's backend options set
    /// its auth gate's hook (`fuz_auth::AuthGate::cookie_clear_hook`), which
    /// clears an invalid session cookie under the auth scope.
    pub cookie_clear: Option<CookieClearHook>,
    /// What serving the router owes — the upkeep run beside it, its live
    /// connections' closer and its detached writes — kept by the
    /// [`GatedRouter`] and discharged by [`crate::serve_with_shutdown`].
    /// `None` owes nothing, which fits only a router with no live
    /// connection, no detached write and no upkeep: one composed with `None`
    /// around a WebSocket, an SSE stream, or a route that spawns a write is
    /// served with no close and no drain, which no type here can refuse.
    pub serve_duties: Option<ServeDuties>,
}

impl StackOptions {
    /// Options for a router with no backend behind it: the given allowlist
    /// (read from [`ALLOWED_ORIGINS_VAR`]) and trusted proxies, request
    /// tracing on, the host gate on, no cookie-clear hook, and no serve
    /// duties.
    ///
    /// Right for the boot-only router, which has no live connection and no
    /// detached write. A server with a backend composes over the backend's
    /// options (`fuz_actions::server::AppBackend::stack_options`), which build
    /// on these and set the backend's pieces.
    #[must_use]
    pub const fn without_backend(
        allowed_origins: AllowedOrigins,
        trusted_proxies: Arc<Vec<ParsedProxy>>,
    ) -> Self {
        Self {
            allowed_origins,
            allowed_origins_var: ALLOWED_ORIGINS_VAR,
            trusted_proxies,
            host_gate: true,
            request_tracing: true,
            cookie_clear: None,
            serve_duties: None,
        }
    }
}

/// A router [`compose_stack`] built — every route, and the fallback, behind
/// the gates.
///
/// Closed to extension: it offers no way to add a route, a fallback, or a
/// layer, and it is not a `tower` service, so it cannot be nested or
/// mounted inside another router either. It is served by
/// [`crate::serve_with_shutdown`], which takes nothing else, and it carries
/// the [`ServeDuties`] it was composed with
/// ([`StackOptions::serve_duties`]), which that serve discharges. Cloning is
/// cheap (an `axum::Router` is `Arc`-backed).
#[derive(Clone)]
pub struct GatedRouter {
    router: Router,
    serve_duties: Option<ServeDuties>,
}

impl std::fmt::Debug for GatedRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatedRouter")
            .field("serve_duties", &self.serve_duties)
            .finish_non_exhaustive()
    }
}

impl GatedRouter {
    /// The composed router and its serve duties, for the serve loop.
    pub(crate) fn into_parts(self) -> (Router, Option<ServeDuties>) {
        (self.router, self.serve_duties)
    }

    /// Whether the router carries [`ServeDuties`] — set when its
    /// [`StackOptions::serve_duties`] was.
    #[must_use]
    pub const fn has_serve_duties(&self) -> bool {
        self.serve_duties.is_some()
    }

    /// Wrap a router that did not go through [`compose_stack`] — for this
    /// crate's own serve-loop tests, which exercise the loop, not the gates.
    #[cfg(test)]
    pub(crate) const fn ungated_for_tests(
        router: Router,
        serve_duties: Option<ServeDuties>,
    ) -> Self {
        Self {
            router,
            serve_duties,
        }
    }

    /// The composed router, to drive in-process (`tower::ServiceExt::oneshot`)
    /// in a test.
    ///
    /// Present only under the test-only `test_router_access` feature. Enabled
    /// from a `[dev-dependencies]` entry, it stays out of a build that
    /// compiles no tests, so a binary from that build cannot reach the
    /// composed router to extend it; a normal edge enabling it — from any
    /// package in the build — would compile it into every binary, and
    /// `cargo xtask check-release` refuses one.
    #[cfg(any(test, feature = "test_router_access"))]
    pub fn into_router_for_testing(self) -> Router {
        self.router
    }

    /// Send one request through the composed router in-process, from `peer`
    /// as the TCP peer, and return the response with its body read whole.
    ///
    /// `serve_with_shutdown` puts the peer on every request (`ConnectInfo`),
    /// which the client-IP layer reads; a `oneshot` has no connection, so this
    /// supplies it — [`TEST_PEER`] unless a test varies the peer. Takes
    /// `&self`, so one router answers many requests.
    ///
    /// Present only under the test-only `test_router_access` feature, as
    /// [`Self::into_router_for_testing`] is.
    ///
    /// # Panics
    ///
    /// When the response body fails to read.
    #[cfg(any(test, feature = "test_router_access"))]
    #[expect(
        clippy::expect_used,
        reason = "a test helper: a body that fails to read is a test fault"
    )]
    pub async fn send_for_testing(
        &self,
        mut request: axum::http::Request<axum::body::Body>,
        peer: std::net::SocketAddr,
    ) -> axum::http::Response<axum::body::Bytes> {
        use tower::ServiceExt as _;
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        let response = match self.router.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        let (parts, body) = response.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX)
            .await
            .expect("the response body reads");
        axum::http::Response::from_parts(parts, bytes)
    }
}

/// The TCP peer [`GatedRouter::send_for_testing`]'s callers send from:
/// loopback, so it is never a real client's, on a fixed ephemeral port.
///
/// Present only under the test-only `test_router_access` feature.
#[cfg(any(test, feature = "test_router_access"))]
pub const TEST_PEER: std::net::SocketAddr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::LOCALHOST,
    40000,
));

/// Compose a server's router: each group gated in the fixed order (module doc
/// § The order), the fallback group gated the same way, and the optional
/// tracing layer around it all.
///
/// A panic anywhere inside the tracing layer answers the generic `500`
/// (module doc § A panic answers 500).
///
/// Every carve-out — a group out of the origin check, or a cap its handler
/// owns — is logged at `info` with its reason, and so is how client IPs
/// resolve: from `X-Forwarded-For` behind the trusted proxies, or the TCP peer
/// when there are none.
///
/// **One path, one group.** Route each path in exactly one group: each group's
/// method router carries the `405` fallback (module doc § A method a path
/// doesn't serve answers 405), and axum refuses to merge two method routers
/// that both carry one. The stack refuses the pair before the merge, naming
/// the path and both groups.
///
/// # Panics
///
/// At boot, before anything is served:
///
/// - when the fallback group is carved out of the origin check
///   ([`RouteGroup::origin_carve_out`]) — it answers every unrouted path, so
///   a carve-out there would admit a foreign `Origin` on all of them; the
///   message names the group;
/// - when a group's router carries a top-level fallback of its own (axum's
///   "Cannot merge two `Router`s that both have a fallback") — the stack
///   mounts the fallback group first, so a group's own fallback cannot be
///   silently replaced by it; put that fallback in the fallback group;
/// - when two groups route the same path, by any methods — the message names
///   the path and both groups; two patterns that differ in text but conflict
///   in axum's matcher (`/a/{x}` beside `/a/{y}`) are refused by axum's merge,
///   whose message names the path;
/// - when a group's [`BodyCap::Bytes`] is so large that one body at the cap
///   can be charged past the process's in-flight budget on inbound JSON
///   ([`crate::inbound_charge_max`] over
///   [`crate::INBOUND_BYTES_BUDGET_PER_PROCESS`]) — it would answer `503`
///   even on an idle server; the message names the group;
/// - when a dependency turned on `serde_json`'s `raw_value` or
///   `arbitrary_precision` feature (axum's `json` turns on the first), under
///   which an object with one particular key doesn't parse as an object; the
///   message says how to find it.
///
/// A fallback nested under a path prefix (`Router::nest`) is part of its
/// group and passes that group's gates; only a top-level one is refused.
#[expect(
    clippy::panic,
    reason = "a carved-out fallback is a boot-time misconfiguration, refused before anything is served"
)]
pub fn compose_stack(
    groups: impl IntoIterator<Item = RouteGroup>,
    fallback: RouteGroup,
    options: &StackOptions,
) -> GatedRouter {
    refuse_special_json_keys();
    if let OriginScope::CarvedOut { reason } = fallback.origin {
        panic!(
            "compose_stack: the fallback group `{}` is carved out of the origin check \
             ({reason}) — the fallback answers every unrouted path, so a foreign Origin \
             would pass on all of them; route the paths that need the carve-out in a \
             group of their own",
            fallback.name
        );
    }
    let groups: Vec<RouteGroup> = groups.into_iter().collect();
    refuse_a_path_in_two_groups(&groups);
    log_trusted_proxies(&options.trusted_proxies);
    // the fallback goes in first: merging a group that carries a top-level
    // fallback into a router that already has one panics, where the reverse
    // order would silently replace the group's
    let router = groups.into_iter().fold(
        Router::new().fallback_service(gate_group(fallback, options)),
        |router, group| router.merge(gate_group(group, options)),
    );
    // outside every method router, which writes `Allow` after its own layers
    // have run (module doc § A method a path doesn't serve answers 405)
    let router = Router::new()
        .fallback_service(router)
        .layer(map_response(keep_allow_on_the_405_only));
    let router = router.layer(CatchPanicLayer::custom(
        |panic: Box<dyn Any + Send + 'static>| panic_response(&*panic),
    ));
    let router = if options.request_tracing {
        router.layer(request_tracing_layer())
    } else {
        router
    };
    GatedRouter {
        router,
        serve_duties: options.serve_duties.clone(),
    }
}

/// Refuse two groups that route one path, naming the path and both groups —
/// axum's own refusal at the merge names neither (§ One path, one group on
/// [`compose_stack`]).
///
/// axum exposes no router's paths, so they are read from its `Debug` output
/// ([`router_paths`]); a pattern pair that differs in text but conflicts in
/// the matcher (`/a/{x}` beside `/a/{y}`) is left to axum's merge, whose
/// refusal names that path.
#[expect(
    clippy::panic,
    reason = "a path routed in two groups is a boot-time misconfiguration, refused before anything is served"
)]
fn refuse_a_path_in_two_groups(groups: &[RouteGroup]) {
    let paths: Vec<Vec<String>> = groups.iter().map(|g| router_paths(&g.router)).collect();
    for (i, earlier) in groups.iter().enumerate() {
        for (j, later) in groups.iter().enumerate().skip(i + 1) {
            if let Some(path) = paths[j].iter().find(|path| paths[i].contains(path)) {
                panic!(
                    "compose_stack: route groups `{}` and `{}` both route `{path}` — route \
                     each path in exactly one group",
                    earlier.name, later.name
                );
            }
        }
    }
}

/// The paths a router routes, read from axum's `Debug` output of its path
/// router (`node: Node { paths: {RouteId(1): "/a", ..} }`); the fallback
/// router's paths, which follow it, are not read. Empty if the output's shape
/// ever changes — the duplicate-path test then fails, not a server.
fn router_paths(router: &Router) -> Vec<String> {
    const MAP: &str = "node: Node { paths: {";
    let debug = format!("{router:?}");
    let Some(start) = debug.find(MAP) else {
        return Vec::new();
    };
    let mut rest = &debug[start + MAP.len()..];
    let mut paths = Vec::new();
    // each entry is `RouteId(<n>): "<path>"`, `, ` between them
    while let Some(entry) = rest.strip_prefix("RouteId(") {
        let Some(open) = entry.find("): \"") else {
            break;
        };
        let Some((path, after)) = read_debug_str(&entry[open + 4..]) else {
            break;
        };
        paths.push(path);
        match after.strip_prefix(", ") {
            Some(next) => rest = next,
            None => break,
        }
    }
    paths
}

/// Read a `Debug`-quoted string's body (its opening quote already consumed),
/// returning it unescaped and the text after its closing quote.
fn read_debug_str(quoted: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = quoted.char_indices();
    while let Some((index, c)) = chars.next() {
        match c {
            '"' => return Some((value, &quoted[index + 1..])),
            '\\' => value.push(chars.next()?.1),
            c => value.push(c),
        }
    }
    None
}

/// Log how the stack resolves client IPs. An empty set is the conservative
/// posture, not a disabled one: every peer fails the trust check, so
/// `X-Forwarded-For` is never believed and `ClientIp` is the TCP peer.
fn log_trusted_proxies(trusted_proxies: &[ParsedProxy]) {
    if trusted_proxies.is_empty() {
        tracing::info!("no trusted proxies configured — XFF ignored, client IP is the TCP peer");
    } else {
        tracing::info!(
            count = trusted_proxies.len(),
            "trusted proxies configured — XFF resolution enabled"
        );
    }
}

/// The response to a request whose handling panicked: the generic `500`,
/// with the panic's message logged. Only the message — the request is not
/// in reach here, so nothing of it is logged.
fn panic_response(panic: &(dyn Any + Send)) -> Response {
    tracing::error!(
        panic = crate::panic_message(panic),
        "request handling panicked; answered 500"
    );
    internal_error_response()
}

async fn method_not_allowed() -> Response {
    method_not_allowed_response()
}

/// Drop `Allow` from any answer but a `405`
/// (module doc § A method a path doesn't serve answers 405).
async fn keep_allow_on_the_405_only(mut response: Response) -> Response {
    if response.status() != StatusCode::METHOD_NOT_ALLOWED {
        response.headers_mut().remove(header::ALLOW);
    }
    response
}

/// One group's router behind its gates, innermost layer first.
fn gate_group(group: RouteGroup, options: &StackOptions) -> Router {
    let RouteGroup {
        name,
        router,
        cap,
        origin,
        refuse_simple_requests,
    } = group;

    // before every layer, so the 405 passes the group's gates like a route
    let mut router = router
        .method_not_allowed_fallback(method_not_allowed)
        .layer(from_fn_with_state(
            Arc::clone(&options.trusted_proxies),
            client_ip_middleware,
        ));
    if refuse_simple_requests {
        router = router.layer(from_fn(simple_request_layer));
    }
    match origin {
        OriginScope::Checked => {
            // inside the origin check, so a refused request gets no clear
            if let Some(hook) = &options.cookie_clear {
                router = router.layer(from_fn_with_state(hook.clone(), cookie_clear_layer));
            }
            router = router.layer(from_fn_with_state(
                options.allowed_origins.clone(),
                origin_layer,
            ));
        }
        OriginScope::CarvedOut { reason } => {
            tracing::info!(
                group = name,
                reason,
                "route group carved out of the origin check"
            );
        }
    }
    if options.host_gate {
        router = router.layer(from_fn_with_state(
            HostGate::new(options.allowed_origins.clone(), options.allowed_origins_var),
            host_layer,
        ));
    }
    match cap {
        BodyCap::Bytes(max_bytes) => {
            // a body that size could never be charged against the process's
            // in-flight budget, so it would answer 503 on an idle server
            assert!(
                crate::inbound_charge_max(max_bytes) <= crate::INBOUND_BYTES_BUDGET_PER_PROCESS,
                "compose_stack: route group `{name}` caps bodies at {max_bytes} bytes — one body \
                 at the cap can be charged {} bytes, past the process's in-flight budget of {}, \
                 so it would be refused even on an idle server; lower the cap",
                crate::inbound_charge_max(max_bytes),
                crate::INBOUND_BYTES_BUDGET_PER_PROCESS,
            );
            router
                .layer(DefaultBodyLimit::max(max_bytes))
                .layer(body_limit_layer(max_bytes))
        }
        BodyCap::HandlerOwned { reason } => {
            tracing::info!(
                group = name,
                reason,
                "route group's body cap is owned by its handlers"
            );
            router
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::body::Body;
    use axum::extract::{ConnectInfo, Extension};
    use axum::http::{Request, StatusCode, header};
    use axum::routing::{get, post};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;
    use crate::ip_resolve::ClientIp;

    const ALLOWED: &str = "https://app.example";
    const FOREIGN: &str = "https://evil.example";
    const SMALL_CAP: usize = 64;
    const LARGE_CAP: usize = 4096;

    async fn ok() -> &'static str {
        "ok"
    }

    async fn echo_body(body: axum::body::Bytes) -> String {
        format!("{}", body.len())
    }

    async fn echo_client_ip(Extension(ClientIp(ip)): Extension<ClientIp>) -> String {
        ip
    }

    async fn panics() -> &'static str {
        panic!("test: the handler panicked")
    }

    async fn not_found() -> (StatusCode, &'static str) {
        (StatusCode::NOT_FOUND, "nothing here")
    }

    fn base_options() -> StackOptions {
        StackOptions::without_backend(
            AllowedOrigins::parse(ALLOWED).unwrap(),
            Arc::new(Vec::new()),
        )
    }

    /// The groups every test composes: two capped groups with caps far apart
    /// (so a body over one is under the other), a handler-owned group, a
    /// carved-out group, and a group that refuses CORS-simple requests.
    fn groups() -> Vec<RouteGroup> {
        vec![
            RouteGroup::new(
                "small",
                Router::new()
                    .route("/small", post(echo_body))
                    .route("/ip", get(echo_client_ip))
                    .route("/panic", get(panics)),
                BodyCap::Bytes(SMALL_CAP),
            ),
            RouteGroup::new(
                "json_only",
                Router::new().route("/json_only", post(echo_body)),
                BodyCap::Bytes(SMALL_CAP),
            )
            .refuse_simple_requests(),
            RouteGroup::new(
                "large",
                Router::new().route("/large", post(echo_body)),
                BodyCap::Bytes(LARGE_CAP),
            ),
            RouteGroup::new(
                "owned",
                Router::new().route("/owned", post(ok)),
                BodyCap::HandlerOwned {
                    reason: "test: the handler bounds its own body",
                },
            ),
            RouteGroup::new(
                "carved",
                Router::new().route("/carved", post(echo_body)),
                BodyCap::Bytes(SMALL_CAP),
            )
            .origin_carve_out("test: refuses browser callers itself"),
        ]
    }

    fn fallback() -> RouteGroup {
        RouteGroup::new(
            "fallback",
            Router::new().fallback(not_found),
            BodyCap::Bytes(SMALL_CAP),
        )
    }

    fn app(options: &StackOptions) -> GatedRouter {
        compose_stack(groups(), fallback(), options)
    }

    /// A `POST` with a declared length of `len` bytes.
    fn post_req(path: &str, len: usize, headers: &[(&str, &str)]) -> Request<Body> {
        let mut builder = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, len.to_string());
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let mut req = builder.body(Body::from(vec![b'x'; len])).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
        req
    }

    async fn send(app: GatedRouter, req: Request<Body>) -> (StatusCode, String) {
        let response = app.into_router_for_testing().oneshot(req).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn status(app: GatedRouter, req: Request<Body>) -> StatusCode {
        send(app, req).await.0
    }

    /// The clear a test hook answers with.
    const CLEAR: &str = "dead=; Max-Age=0";

    /// A hook that clears for a request carrying `cookie: dead=1` on a path
    /// under `/scoped`, and records every path it was asked about.
    fn test_cookie_clear(asked: Arc<std::sync::Mutex<Vec<String>>>) -> CookieClearHook {
        CookieClearHook::new(move |path, headers| {
            asked.lock().unwrap().push(path.to_owned());
            (path.starts_with("/scoped")
                && headers.get(header::COOKIE).is_some_and(|v| v == "dead=1"))
            .then(|| axum::http::HeaderValue::from_static(CLEAR))
        })
    }

    async fn sets_a_cookie() -> impl axum::response::IntoResponse {
        (
            axum::response::AppendHeaders([
                (header::SET_COOKIE, "dead=fresh"),
                (header::SET_COOKIE, "other=1"),
            ]),
            "ok",
        )
    }

    async fn switches_protocols() -> StatusCode {
        StatusCode::SWITCHING_PROTOCOLS
    }

    /// A stack with the cookie-clear hook: a checked group, a group that
    /// refuses CORS-simple requests, a carved-out group, and the fallback.
    fn cookie_clear_app(asked: &Arc<std::sync::Mutex<Vec<String>>>) -> GatedRouter {
        let options = StackOptions {
            cookie_clear: Some(test_cookie_clear(Arc::clone(asked))),
            ..base_options()
        };
        compose_stack(
            [
                RouteGroup::new(
                    "scoped",
                    Router::new()
                        .route("/scoped/ok", post(echo_body))
                        .route("/scoped/login", post(sets_a_cookie))
                        .route("/scoped/upgrade", get(switches_protocols))
                        .route("/outside", post(echo_body)),
                    BodyCap::Bytes(SMALL_CAP),
                ),
                RouteGroup::new(
                    "json_only",
                    Router::new().route("/scoped/json_only", post(echo_body)),
                    BodyCap::Bytes(SMALL_CAP),
                )
                .refuse_simple_requests(),
                RouteGroup::new(
                    "carved",
                    Router::new().route("/scoped/carved", post(echo_body)),
                    BodyCap::Bytes(SMALL_CAP),
                )
                .origin_carve_out("test: refuses browser callers itself"),
            ],
            fallback(),
            &options,
        )
    }

    /// Send `req` and answer its status and `Set-Cookie` lines, in order.
    async fn set_cookies(app: GatedRouter, req: Request<Body>) -> (StatusCode, Vec<String>) {
        let response = app.into_router_for_testing().oneshot(req).await.unwrap();
        let cookies = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        (response.status(), cookies)
    }

    const DEAD_COOKIE: (&str, &str) = ("cookie", "dead=1");

    #[tokio::test]
    async fn the_cookie_clear_is_written_where_the_hook_says() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let app = || cookie_clear_app(&asked);
        // a routed path, an unrouted one (the fallback group), and a refusal
        // from a layer inside the clear's — each cleared
        for (path, content_type, status) in [
            ("/scoped/ok", "application/json", StatusCode::OK),
            (
                "/scoped/unrouted",
                "application/json",
                StatusCode::NOT_FOUND,
            ),
            (
                "/scoped/json_only",
                "text/plain",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
        ] {
            let mut req = post_req(path, 1, &[DEAD_COOKIE]);
            req.headers_mut()
                .insert(header::CONTENT_TYPE, content_type.parse().unwrap());
            assert_eq!(
                set_cookies(app(), req).await,
                (status, vec![CLEAR.to_owned()]),
                "{path}"
            );
        }
        // the hook's own verdict: another path, another cookie, no cookie
        for (path, headers) in [
            ("/outside", &[DEAD_COOKIE][..]),
            ("/scoped/ok", &[("cookie", "dead=2")][..]),
            ("/scoped/ok", &[][..]),
        ] {
            let (status, cookies) = set_cookies(app(), post_req(path, 1, headers)).await;
            assert_eq!((status, cookies), (StatusCode::OK, vec![]), "{path}");
        }
        // the hook is handed the path the router read
        assert!(
            asked
                .lock()
                .unwrap()
                .contains(&"/scoped/unrouted".to_owned())
        );
    }

    /// The clear sits inside the gates: a request the body cap, the host gate,
    /// or the origin check refuses never reaches the hook.
    #[tokio::test]
    async fn a_request_an_outer_gate_refuses_gets_no_cookie_clear() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        for (headers, len, status) in [
            (
                &[DEAD_COOKIE, ("origin", FOREIGN)][..],
                1,
                StatusCode::FORBIDDEN,
            ),
            (
                &[DEAD_COOKIE, ("host", "rebind.example")][..],
                1,
                StatusCode::FORBIDDEN,
            ),
            (
                &[DEAD_COOKIE][..],
                SMALL_CAP + 1,
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let req = post_req("/scoped/ok", len, headers);
            assert_eq!(
                set_cookies(cookie_clear_app(&asked), req).await,
                (status, vec![]),
                "{headers:?}"
            );
        }
        assert!(asked.lock().unwrap().is_empty(), "the hook was never asked");
        // a group carved out of the origin check has no clear layer either
        let req = post_req("/scoped/carved", 1, &[DEAD_COOKIE]);
        assert_eq!(
            set_cookies(cookie_clear_app(&asked), req).await,
            (StatusCode::OK, vec![])
        );
        assert!(asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_cookie_clear_precedes_the_handlers_own_set_cookie() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let req = post_req("/scoped/login", 1, &[DEAD_COOKIE]);
        assert_eq!(
            set_cookies(cookie_clear_app(&asked), req).await,
            (
                StatusCode::OK,
                vec![
                    CLEAR.to_owned(),
                    "dead=fresh".to_owned(),
                    "other=1".to_owned()
                ]
            )
        );
        // without a dead cookie the handler's lines stand alone
        let req = post_req("/scoped/login", 1, &[]);
        assert_eq!(
            set_cookies(cookie_clear_app(&asked), req).await.1,
            ["dead=fresh", "other=1"]
        );
    }

    #[tokio::test]
    async fn an_accepted_upgrade_carries_no_cookie_clear() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut req = Request::get("/scoped/upgrade")
            .header(DEAD_COOKIE.0, DEAD_COOKIE.1)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
        assert_eq!(
            set_cookies(cookie_clear_app(&asked), req).await,
            (StatusCode::SWITCHING_PROTOCOLS, vec![])
        );
        // the hook did say to clear: the status is what held it back
        assert_eq!(*asked.lock().unwrap(), ["/scoped/upgrade"]);
    }

    #[tokio::test]
    async fn a_panic_answers_the_generic_500_and_the_router_serves_on() {
        let router = app(&base_options());
        let mut req = Request::get("/panic").body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
        let response = router
            .clone()
            .into_router_for_testing()
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, r#"{"error":"internal_error"}"#);
        // the same router answers the next request
        assert_eq!(
            send(router, post_req("/small", 1, &[])).await,
            (StatusCode::OK, "1".to_owned())
        );
    }

    #[tokio::test]
    async fn every_capped_group_answers_413_before_403() {
        let options = base_options();
        for (path, cap) in [
            ("/small", SMALL_CAP),
            ("/large", LARGE_CAP),
            ("/carved", SMALL_CAP),
            ("/unrouted", SMALL_CAP),
        ] {
            let over = post_req(path, cap + 1, &[("origin", FOREIGN)]);
            let (status, body) = send(app(&options), over).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
            assert_eq!(body, r#"{"error":"payload_too_large"}"#, "{path}");
        }
    }

    #[tokio::test]
    async fn each_group_is_held_to_its_own_cap() {
        let options = base_options();
        // over the small cap, under the large one: only the small group refuses
        let len = SMALL_CAP * 2;
        assert_eq!(
            status(app(&options), post_req("/small", len, &[])).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            send(app(&options), post_req("/large", len, &[])).await,
            (StatusCode::OK, len.to_string())
        );
        // at the cap passes
        assert_eq!(
            status(app(&options), post_req("/small", SMALL_CAP, &[])).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_foreign_origin_is_refused_on_every_checked_group_and_the_fallback() {
        let options = base_options();
        for path in ["/small", "/large", "/owned", "/unrouted"] {
            let (status, body) =
                send(app(&options), post_req(path, 1, &[("origin", FOREIGN)])).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(body, r#"{"error":"forbidden_origin"}"#, "{path}");
        }
    }

    #[tokio::test]
    async fn a_handler_owned_cap_answers_the_origin_check_first() {
        // the recorded exception: no cap layer, so the header refusal wins
        let options = base_options();
        assert_eq!(
            status(
                app(&options),
                post_req("/owned", LARGE_CAP * 4, &[("origin", FOREIGN)])
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app(&options), post_req("/owned", LARGE_CAP * 4, &[])).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_carved_out_group_admits_a_foreign_origin_and_only_that_group() {
        let options = base_options();
        assert_eq!(
            status(
                app(&options),
                post_req("/carved", 1, &[("origin", FOREIGN)])
            )
            .await,
            StatusCode::OK
        );
        // the carve-out does not leak to a sibling or to the fallback
        assert_eq!(
            status(app(&options), post_req("/small", 1, &[("origin", FOREIGN)])).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(
                app(&options),
                post_req("/nowhere", 1, &[("origin", FOREIGN)])
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn an_absent_or_allowed_origin_passes_everywhere() {
        let options = base_options();
        for path in ["/small", "/large", "/owned", "/carved"] {
            for headers in [&[][..], &[("origin", ALLOWED)][..]] {
                assert_eq!(
                    status(app(&options), post_req(path, 1, headers)).await,
                    StatusCode::OK,
                    "{path} {headers:?}"
                );
            }
        }
        // the fallback answers its own 404, not a gate's
        assert_eq!(
            send(app(&options), post_req("/unrouted", 1, &[])).await,
            (StatusCode::NOT_FOUND, "nothing here".to_owned())
        );
    }

    #[tokio::test]
    async fn an_empty_fallback_router_is_gated_too() {
        // a consumer with no fallback of its own passes an empty router, whose
        // default 404 must still sit behind the gates
        let options = base_options();
        let router = compose_stack(
            groups(),
            RouteGroup::new("fallback", Router::new(), BodyCap::Bytes(SMALL_CAP)),
            &options,
        );
        assert_eq!(
            status(router.clone(), post_req("/x", 1, &[("origin", FOREIGN)])).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(
                router.clone(),
                post_req("/x", SMALL_CAP + 1, &[("origin", FOREIGN)])
            )
            .await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            status(router, post_req("/x", 1, &[])).await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn the_host_gate_sits_inside_the_cap() {
        let options = base_options();
        let foreign_host = [("host", "rebind.example")];
        assert_eq!(
            send(app(&options), post_req("/small", 1, &foreign_host)).await,
            (
                StatusCode::FORBIDDEN,
                r#"{"error":"forbidden_host"}"#.to_owned()
            )
        );
        assert_eq!(
            status(
                app(&options),
                post_req("/small", SMALL_CAP + 1, &foreign_host)
            )
            .await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // loopback passes; a cleared gate passes anything
        assert_eq!(
            status(
                app(&options),
                post_req("/small", 1, &[("host", "localhost:4000")])
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            status(
                app(&StackOptions {
                    host_gate: false,
                    ..base_options()
                }),
                post_req("/small", 1, &foreign_host)
            )
            .await,
            StatusCode::OK
        );
    }

    /// A form `POST` of `len` bytes to `path`, from `origin` when given.
    fn form_req(path: &str, len: usize, origin: Option<&str>) -> Request<Body> {
        let mut req = post_req(path, len, &[]);
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        if let Some(origin) = origin {
            req.headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
        }
        req
    }

    #[tokio::test]
    async fn the_simple_request_gate_sits_inside_the_origin_check() {
        let options = base_options();
        assert_eq!(
            status(app(&options), form_req("/json_only", 1, None)).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            status(app(&options), form_req("/json_only", 1, Some(FOREIGN))).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(
                app(&options),
                form_req("/json_only", SMALL_CAP + 1, Some(FOREIGN))
            )
            .await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // JSON still passes the group that refuses forms
        assert_eq!(
            status(app(&options), post_req("/json_only", 1, &[])).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn the_simple_request_gate_is_per_group() {
        // a group that takes a form or multipart upload leaves it off, while a
        // sibling refuses — neither leaks to the other, nor to the fallback
        let options = base_options();
        assert_eq!(
            status(app(&options), form_req("/small", 1, None)).await,
            StatusCode::OK
        );
        assert_eq!(
            status(app(&options), form_req("/json_only", 1, None)).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            status(app(&options), form_req("/unrouted", 1, None)).await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn handlers_see_the_resolved_client_ip() {
        let options = base_options();
        let mut req = Request::get("/ip").body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 1, 2, 3], 4000))));
        assert_eq!(
            send(app(&options), req).await,
            (StatusCode::OK, "10.1.2.3".to_owned())
        );
    }

    /// With no trusted proxy the header is never believed, so a caller can't
    /// mint a fresh per-IP bucket by writing one.
    #[tokio::test]
    async fn an_empty_proxy_set_ignores_a_forged_forwarded_for() {
        let options = base_options();
        let mut req = Request::get("/ip")
            .header("x-forwarded-for", "198.51.100.9")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 1, 2, 3], 4000))));
        assert_eq!(
            send(app(&options), req).await,
            (StatusCode::OK, "10.1.2.3".to_owned())
        );
    }

    #[tokio::test]
    async fn the_default_body_limit_follows_the_cap() {
        // a cap above axum's 2 MiB default holds a buffering extractor to the
        // cap, not to the default
        const BIG: usize = 3 * 1024 * 1024;
        let router = compose_stack(
            vec![RouteGroup::new(
                "big",
                Router::new().route("/big", post(echo_body)),
                BodyCap::Bytes(BIG),
            )],
            fallback(),
            &base_options(),
        );
        let len = BIG - 1;
        assert_eq!(
            send(router, post_req("/big", len, &[])).await,
            (StatusCode::OK, len.to_string())
        );
    }

    #[test]
    fn a_group_is_checked_until_carved_out() {
        let group = RouteGroup::new("g", Router::new(), BodyCap::Bytes(1));
        assert_eq!(group.origin(), OriginScope::Checked);
        assert!(!group.refuses_simple_requests());
        let group = group.origin_carve_out("why").refuse_simple_requests();
        assert_eq!(group.origin(), OriginScope::CarvedOut { reason: "why" });
        assert!(group.refuses_simple_requests());
        assert_eq!(group.name(), "g");
        assert_eq!(group.cap(), BodyCap::Bytes(1));
    }

    #[test]
    #[should_panic(expected = "both have a fallback")]
    fn a_group_with_its_own_fallback_is_refused_at_composition() {
        // a group's top-level fallback would otherwise be replaced by the
        // fallback group's without a word — a consumer's SPA fallback gone
        let spa = RouteGroup::new(
            "spa",
            Router::new().route("/app", get(ok)).fallback(ok),
            BodyCap::Bytes(SMALL_CAP),
        );
        let _ = compose_stack([spa], fallback(), &base_options());
    }

    #[test]
    #[should_panic(expected = "route group `huge` caps bodies at")]
    fn a_body_cap_past_the_process_budget_is_refused_at_composition() {
        let huge = RouteGroup::new(
            "huge",
            Router::new().route("/huge", post(ok)),
            BodyCap::Bytes(crate::INBOUND_BYTES_BUDGET_PER_PROCESS),
        );
        let _ = compose_stack([huge], fallback(), &base_options());
    }

    #[test]
    fn the_largest_body_cap_the_process_budget_holds_composes() {
        let tokens_heap = crate::MAX_JSON_TOKENS * crate::JSON_TOKEN_HEAP_BYTES;
        let largest = RouteGroup::new(
            "largest",
            Router::new().route("/largest", post(ok)),
            BodyCap::Bytes(crate::INBOUND_BYTES_BUDGET_PER_PROCESS - tokens_heap),
        );
        let _ = compose_stack([largest], fallback(), &base_options());
    }

    #[test]
    #[should_panic(expected = "the fallback group `static` is carved out of the origin check")]
    fn a_carved_out_fallback_is_refused_at_composition() {
        // the fallback answers every unrouted path — carved out, a foreign
        // Origin would pass on all of them
        let carved = RouteGroup::new(
            "static",
            Router::new().fallback(not_found),
            BodyCap::Bytes(SMALL_CAP),
        )
        .origin_carve_out("test: a carve-out where none may go");
        let _ = compose_stack(groups(), carved, &base_options());
    }

    #[tokio::test]
    async fn a_nested_fallback_stays_inside_its_group() {
        // a fallback under a prefix is part of the group: it composes, answers
        // that prefix's unrouted paths, and passes the group's gates
        let nested = RouteGroup::new(
            "nested",
            Router::new().nest(
                "/api",
                Router::new().route("/a", get(ok)).fallback(not_found),
            ),
            BodyCap::Bytes(SMALL_CAP),
        );
        let router = compose_stack([nested], fallback(), &base_options());
        assert_eq!(
            status(
                router.clone(),
                post_req("/api/x", 1, &[("origin", FOREIGN)])
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(router, post_req("/api/x", 1, &[])).await,
            StatusCode::NOT_FOUND
        );
    }

    /// A request with no body, from the loopback peer.
    fn bare_req(method: &str, path: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let mut req = builder.body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
        req
    }

    /// The status, the `Allow` methods as a sorted set, and the body.
    async fn send_allow(app: GatedRouter, req: Request<Body>) -> (StatusCode, Vec<String>, String) {
        let response = app.into_router_for_testing().oneshot(req).await.unwrap();
        let status = response.status();
        let mut allow: Vec<String> = response.headers().get(header::ALLOW).map_or_default(|v| {
            v.to_str()
                .unwrap()
                .split(',')
                .map(|m| m.trim().to_owned())
                .collect()
        });
        allow.sort();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, allow, String::from_utf8_lossy(&body).into_owned())
    }

    const METHOD_NOT_ALLOWED_BODY: &str = r#"{"error":"method_not_allowed"}"#;

    #[tokio::test]
    async fn a_method_a_routed_path_does_not_serve_is_the_json_405_with_allow() {
        let options = base_options();
        for (method, path, allow) in [
            ("GET", "/small", vec!["POST"]),
            ("PUT", "/small", vec!["POST"]),
            ("OPTIONS", "/small", vec!["POST"]),
            ("POST", "/ip", vec!["GET", "HEAD"]),
            ("DELETE", "/ip", vec!["GET", "HEAD"]),
            // every group, the carved-out and handler-owned ones included
            ("GET", "/owned", vec!["POST"]),
            ("GET", "/carved", vec!["POST"]),
            ("GET", "/json_only", vec!["POST"]),
        ] {
            let (status, got_allow, body) =
                send_allow(app(&options), bare_req(method, path, &[])).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
            assert_eq!(got_allow, allow, "{method} {path}");
            assert_eq!(body, METHOD_NOT_ALLOWED_BODY, "{method} {path}");
        }
        // `HEAD` is served wherever `GET` is, and is the 405 where it isn't
        assert_eq!(
            status(app(&options), bare_req("HEAD", "/ip", &[])).await,
            StatusCode::OK
        );
        let (status_head, allow_head, body_head) =
            send_allow(app(&options), bare_req("HEAD", "/small", &[])).await;
        assert_eq!(status_head, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(allow_head, vec!["POST"]);
        // the body is the server's to drop on a HEAD; in-process it is still there
        assert!(body_head.is_empty() || body_head == METHOD_NOT_ALLOWED_BODY);
    }

    #[tokio::test]
    async fn the_405_is_behind_the_origin_check_and_carries_the_cookie_clear() {
        let options = base_options();
        // a foreign Origin is refused before the method is looked at
        let (status_foreign, allow_foreign, _) = send_allow(
            app(&options),
            bare_req("PUT", "/small", &[("origin", FOREIGN)]),
        )
        .await;
        assert_eq!(status_foreign, StatusCode::FORBIDDEN);
        // the gates' refusals carry no `Allow`, as on the TS twin: the host
        // gate's 403 and the cap's 413 as well as the origin check's
        assert!(allow_foreign.is_empty());
        for (req, refused) in [
            (
                bare_req("PUT", "/small", &[("host", "evil.example")]),
                StatusCode::FORBIDDEN,
            ),
            (
                bare_req("PUT", "/small", &[("content-length", "100000000")]),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let (status, allow, _) = send_allow(app(&options), req).await;
            assert_eq!(status, refused);
            assert!(allow.is_empty(), "{status}");
        }
        // the clear rides the 405 under the hook's scope
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (status_clear, cookies) = set_cookies(
            cookie_clear_app(&asked),
            bare_req("PUT", "/scoped/ok", &[DEAD_COOKIE]),
        )
        .await;
        assert_eq!(status_clear, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(cookies, vec![CLEAR.to_owned()]);
    }

    /// A handler's own `405` keeps the `Allow` it wrote, and a handler's
    /// answer at any other status loses one.
    #[tokio::test]
    async fn a_handlers_own_allow_survives_only_on_a_405() {
        use axum::response::IntoResponse;

        async fn own_405() -> Response {
            (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "GET, HEAD")],
            )
                .into_response()
        }
        async fn ok_with_allow() -> Response {
            ([(header::ALLOW, "GET")], "ok").into_response()
        }
        let options = base_options();
        let app = || {
            compose_stack(
                [RouteGroup::new(
                    "own",
                    Router::new().route("/ok_with_allow", get(ok_with_allow)),
                    BodyCap::Bytes(SMALL_CAP),
                )],
                RouteGroup::new(
                    "fallback",
                    Router::new().fallback(own_405),
                    BodyCap::Bytes(SMALL_CAP),
                ),
                &options,
            )
        };
        let (status, allow, _) = send_allow(app(), bare_req("PUT", "/anything", &[])).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(allow, vec!["GET", "HEAD"]);
        let (status, allow, _) = send_allow(app(), bare_req("GET", "/ok_with_allow", &[])).await;
        assert_eq!(status, StatusCode::OK);
        assert!(allow.is_empty());
    }

    /// Two groups routing one path refuse to compose, by disjoint methods too
    /// (the 405 fallback on each group's method router is what axum's merge
    /// would refuse, naming neither), and the refusal names the path and both
    /// groups.
    #[test]
    #[should_panic(expected = "route groups `a` and `b` both route `/split`")]
    fn a_path_routed_in_two_groups_is_refused_at_composition() {
        let _ = compose_stack(
            [
                RouteGroup::new(
                    "a",
                    Router::new().route("/split", get(ok)),
                    BodyCap::Bytes(SMALL_CAP),
                ),
                RouteGroup::new(
                    "b",
                    Router::new().route("/split", post(ok)),
                    BodyCap::Bytes(SMALL_CAP),
                ),
            ],
            fallback(),
            &base_options(),
        );
    }

    /// The same method in both groups, past a group that shares none, names
    /// the pair that collides — not the first group.
    #[test]
    #[should_panic(expected = "route groups `b` and `c` both route `/items/{id}`")]
    fn the_colliding_pair_is_named_whatever_its_place() {
        let _ = compose_stack(
            [
                RouteGroup::new(
                    "a",
                    Router::new().route("/other", get(ok)),
                    BodyCap::Bytes(SMALL_CAP),
                ),
                RouteGroup::new(
                    "b",
                    Router::new()
                        .route("/list", get(ok))
                        .route("/items/{id}", get(ok)),
                    BodyCap::Bytes(SMALL_CAP),
                ),
                RouteGroup::new(
                    "c",
                    Router::new().route("/items/{id}", get(ok)),
                    BodyCap::Bytes(SMALL_CAP),
                ),
            ],
            fallback(),
            &base_options(),
        );
    }

    /// Every path a router routes is read, a pattern with `{..}` and an
    /// escaped character among them, and none of its fallback router's.
    #[test]
    fn router_paths_reads_every_routed_path() {
        let router = Router::new()
            .route("/a", get(ok))
            .route("/items/{id}", get(ok).post(ok))
            .route("/files/{*rest}", get(ok))
            .route("/quote\"d", get(ok))
            .fallback(ok);
        let mut paths = router_paths(&router);
        paths.sort();
        assert_eq!(paths, ["/a", "/files/{*rest}", "/items/{id}", "/quote\"d"]);
        assert!(router_paths(&Router::new()).is_empty());
    }
}
