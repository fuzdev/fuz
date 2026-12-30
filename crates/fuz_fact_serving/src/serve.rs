//! Content-addressed fact serving — cell-scoped per-reference reads + an
//! admin-only bare-hash read. The axum twin of `fuz_app`'s `serve_fact_route.ts`.
//!
//! Two routes serve fact bytes from `fuz_fact`'s store:
//!
//! - `GET /api/cells/{cell_id}/facts/{hash}` — the **per-reference read**. The
//!   request names the referencing cell; authz is scoped to that one edge:
//!   `the caller views the cell AND cell.refs includes hash`, the cell read
//!   in one query (`fuz_cell`'s `query_cell_for_caller`). This is the
//!   path non-admin callers use.
//! - `GET /api/facts/{hash}` — the **bare-hash read**, admin-only.
//!
//! Embedded facts stream from the `fact.bytes` column; external facts
//! (`file:<shard>/<rest>` URLs) either emit an `X-Accel-Redirect` into nginx's
//! internal facts location (production — set `x_accel` to a validated
//! [`XAccelConfig`](crate::nginx::XAccelConfig)) or stream from disk under
//! `facts_dir` (dev / tests).
//!
//! ## Authorization — authz lives on the cell→fact edge, not the hash
//!
//! Facts are global, content-addressed, owner-less bytes: identical bytes from
//! different owners dedup to **one** `fact` row. Keying access control on the
//! bare hash would union visibility across every owner that references it —
//! A's private bytes would leak the instant B referenced identical bytes from a
//! public cell. So authz is scoped to the `(cell, hash)` edge: a caller reads a
//! fact *through a specific cell it can view that references the hash*.
//!
//! The edge is only as safe as what may create it. A cell's `refs` derive from
//! its `data`, and any account that can write a cell writes its `data` — so
//! this route alone would make a known hash a read capability: name it in a
//! cell you own, flip the cell public, and the bytes serve to the world, while
//! a 200 against a 404 says whether the fact exists. What closes that is
//! **possession-gated ref admission** on the cell verbs (`fuz_cell_actions`): a
//! non-admin `cell_create` / `cell_update` / `cell_clone` may introduce a ref
//! only to a fact its acting actor holds — one it put the bytes of, recorded
//! in `fact_holder` on every put that names the actor, a deduplicated one
//! included — and is refused `403 cell_ref_not_held` otherwise, the same answer
//! whether or not a fact is stored. Refs a cell already carries stay admitted
//! through updates and clones, so a viewer who clones a cell carries its refs:
//! what a viewer can read through a cell, it can republish — no more than
//! downloading the bytes and uploading them again. A serve is a snapshot of the
//! edge at read time; revoking someone's access to a cell does not withdraw
//! refs they already wrote elsewhere. Writers that bypass the verbs (seeds, raw
//! inserts) are trusted and not admitted.
//!
//! The bare-hash route is **admin-only**: it serves any stored fact, including
//! one no cell references.
//!
//! ## The public-route auth model (the subtle part)
//!
//! The cell-scoped route is a **pure-public** route — it does not reject
//! unauthenticated callers (a public cell's facts are world-readable). It
//! resolves the caller's [`fuz_auth::RequestActorContext`] via
//! [`fuz_auth::AuthGate::public_request_context`], which walks the same
//! daemon-token → cookie → bearer credential pipeline every other spine
//! surface walks and then applies the public-route disambiguation that mirrors
//! the TS `build_public_request_context`:
//!
//! - **unauthenticated** → `None` (anonymous): admitted only by a
//!   `visibility = 'public'` cell.
//! - **single-actor account** → resolve that actor + its `role_grants`.
//! - **multi-actor account** → `None` (anonymous): a public route has no
//!   `acting` slot to disambiguate, so a multi-actor caller is treated as
//!   anonymous.
//! - **scope-narrowed API token** → `None` (anonymous), *not* a refusal: rule
//!   3 says a narrowed token reaches no non-RPC surface, but on a route that
//!   admits anonymous callers a `403` would enforce nothing — the holder drops
//!   the `Authorization` header and re-reads every public cell anyway. The
//!   downgrade hands the credential exactly the reach it could obtain
//!   regardless. Sessions and daemon tokens are `TokenScope::Full` by
//!   construction and keep their full visibility.
//!
//! The bare-hash route, being authed-admin, resolves the account-grain
//! [`fuz_auth::AuthGate::resolve_credential`] directly, adds the `?acting=`
//! selector for multi-actor admins, and — reading no anonymous surface —
//! *refuses* a narrowed token (403) rather than downgrading it.
//!
//! ## The origin check
//!
//! Both routes open with the gate's origin check
//! ([`fuz_auth::AuthGate::check_origin`]), and the stack's `origin_layer`
//! runs ahead of the params extractor ([`RouteParams`]): a page from a
//! foreign origin is refused `403` before anything is read, as the TS twin's
//! origin middleware refuses it ahead of the route. A request with no `Origin`
//! — an `<img>` load, a CLI fetch — is unaffected.
//!
//! ## 404-mask
//!
//! On the cell-scoped route, `404` is the universal "not viewable" response:
//! missing fact, missing / unviewable cell, or a cell that doesn't reference
//! the hash. We never distinguish `403` from `404` there — neither a fact's
//! existence nor a cell→fact edge should leak. The view check runs before the
//! edge check, so an unviewable cell does the same work whether or not it
//! references the hash — its refs don't leak through response timing either.
//!
//! ## Internal failures
//!
//! Past caller resolution, a failure of the handler's own — the cell, grant,
//! or fact read; the bare route's actor and role reads; opening an external
//! fact's file for a reason other than its absence — answers the spine's flat
//! 500 `{"error": "internal_error"}` ([`fuz_http::internal_error_response`])
//! on both routes, the detail logged and not sent; the database being
//! unavailable to it ([`fuz_http::is_unavailable_in_chain`]), its own failed
//! pool checkout included, answers the flat 503
//! `{"error": "service_unavailable"}`
//! ([`fuz_http::db_unavailable_response`]). Neither is folded into the `404`
//! mask: each reports a server fault and names no fact or edge. Each of these
//! is decided before the response starts; a disk read that fails once the
//! bytes are streaming has no status left to change.
//!
//! A failed credential read answers [`fuz_auth::CredentialReadFault`]'s
//! response on both routes — 503 for a failed checkout, a timed-out query, or
//! a deadlock's victim, the plain-text 500 for any other failed query — the TS
//! twin's answer when a read throws out of its
//! auth middleware: the request goes on neither as anonymous nor as a
//! lower-priority credential. Past the credential read, a failure of
//! [`fuz_auth::AuthGate::public_request_context`]'s own pool checkout, a
//! timed-out read, or a deadlock's victim answers the flat 503
//! ([`fuz_auth::PublicContextFault::CallerUnavailable`]) and any other failure of
//! its actor or role-grant read the flat 500
//! ([`fuz_auth::PublicContextFault::CallerRead`]) on the cell-scoped route,
//! never an anonymous caller.
//!
//! For the cell, grant, and fact reads, and the cell-scoped route's actor and
//! role-grant reads, the flat bodies are the ones `fuz_app`'s route pipeline
//! answers when the twin's handler throws.
//!
//! ## Params refusal
//!
//! Both path params are validated before anything else, under the grammars
//! the TS twin declares in `spec.params` (`cell_id: Uuid`, `hash:
//! FactHashSchema`): `cell_id` takes the wire UUID grammar
//! ([`fuz_http::is_valid_uuid`]) rather than `Uuid::parse_str`'s wider one,
//! which would normalize an off-grammar id onto a stored row, and `hash` is
//! read by [`ContentHash::parse_fact_hash`] — `blake3:` and 64 lowercase hex,
//! nothing else. A refusal is the spine's flat
//! 400 `{"error": "invalid_route_params"}`, the body `fuz_app`'s params
//! middleware emits, which is what lets a consumer put these routes on its
//! round-trip-validated surface.
//!
//! The twin declares that 400 with `error` and an optional `issues`
//! array of wire issues — `issues` is a development-only
//! diagnostic its own production build omits — so the flat body the spine
//! returns, carrying no `issues` like every other flat-REST refusal here,
//! satisfies the round-trip surface a consumer mounts both twins on.
//!
//! ## Untrusted-content hardening
//!
//! Fact bytes are served inline, with a producer-supplied `content_type`. To
//! stop a fact stored as (or sniffable to) `text/html`
//! from executing as stored XSS for any reader of a referencing cell, **every**
//! served-fact response carries `X-Content-Type-Options: nosniff` +
//! `Content-Security-Policy: default-src 'none'; sandbox` (the
//! [`FACT_SECURITY_HEADERS`](crate::fact_security_headers::FACT_SECURITY_HEADERS)
//! set, byte-identical with the TS twin `serve_fact_route.ts`). The embedded
//! and disk-stream branches set them in `body_response`. On the
//! `X-Accel-Redirect` branch nginx serves the bytes, and the hardening headers
//! the client sees come from the internal facts location, not this response —
//! that location must carry the lines
//! [`fact_security_header_directives`](crate::fact_security_headers::fact_security_header_directives)
//! renders, which [`XAccelConfig`](crate::nginx::XAccelConfig) enforces.
//! `Content-Disposition: attachment` is deliberately **not** added — it would
//! force-download and break legitimate inline image rendering.
//!
//! Those headers don't stop a page of the app from loading a fact with a
//! `<script src>` or a `<link rel="stylesheet">` when its type is a script's or
//! a style sheet's, so such a fact is served as `text/plain`, whatever the case,
//! parameters or whitespace of the stored type.
//!
//! ## Defense-in-depth
//!
//! The `external_url` is re-validated before issuing `X-Accel-Redirect` or a
//! disk read, even though `fuz_fact` only ever writes the right one: it must be
//! the strict `file:<shard>/<rest>` shape, or a row-injection bug upstream
//! would hand nginx / the filesystem an attacker-controlled path, and it must
//! be the address of the requested hash
//! ([`fuz_fact::ParsedFileFactUrl::addresses`]), or a row whose URL names another
//! fact's file would serve those bytes under this hash — past this hash's
//! admission, and with no re-hash on this path to catch it. Either failure is
//! logged, naming the hash and not the URL, and answered as the masked `404`.

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, RawQuery, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use deadpool_postgres::GenericClient;
use fuz_auth::route_helpers::require_acting_role;
use fuz_auth::{AuthGate, ROLE_ADMIN, parse_acting_query};
use fuz_cell::CellAccess;
use fuz_cell::cell_queries::query_cell_for_caller;
use fuz_crypto::ContentHash;
use fuz_fact::{fact_disk_join, parse_file_fact_url, query_get_fact, query_get_fact_meta};
use fuz_http::{
    ClientIp, RouteParams, invalid_query_params_response, invalid_route_params_response,
    parse_wire_uuid, query_first, read_query_pairs, reject_unknown_query_keys,
};

use crate::fact_security_headers::{FACT_CONTENT_SECURITY_POLICY, FACT_X_CONTENT_TYPE_OPTIONS};

/// `Cache-Control` for fact responses — 5 min revocation window.
const CACHE_CONTROL: &str = "private, max-age=300";

/// The type of a fact stored without a `content_type`, or with one
/// [`to_served_content_type`] can't use.
const DEFAULT_FACT_CONTENT_TYPE: &str = "application/octet-stream";

/// What a script or a style sheet is served as, a type `nosniff` stops a page
/// from running or applying.
const INERT_FACT_CONTENT_TYPE: &str = "text/plain";

/// The types a browser runs from a `<script src>` or an import, or applies from
/// a `<link rel="stylesheet">`: every JavaScript MIME type of the MIME Sniffing
/// standard, WebAssembly, which HTML runs as a module script, and CSS.
///
/// JSON isn't here, since a JSON module is data that a running script asked for.
/// Neither is XSLT (`text/xsl`), because `nosniff` checks the type of scripts
/// and style sheets alone, so another type wouldn't stop a page from applying
/// one.
const SCRIPT_AND_STYLE_TYPES: [&str; 18] = [
    "application/ecmascript",
    "application/javascript",
    "application/x-ecmascript",
    "application/x-javascript",
    "text/ecmascript",
    "text/javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
    "text/x-ecmascript",
    "text/x-javascript",
    "application/wasm",
    "text/css",
];

/// Whether a browser could read `content_type` as one of
/// [`SCRIPT_AND_STYLE_TYPES`], whatever its case and the text after it. A browser
/// may split the header at its commas and take the first type or the last, so one
/// anywhere in the list counts. Firefox ends a type at whitespace too
/// (`text/javascript charset=utf-8`), so it ends here at the first character a
/// type can't hold. Both can only refuse more.
fn is_script_or_style_type(content_type: &str) -> bool {
    content_type.split(',').any(|value| {
        let essence = value
            .trim_start_matches([' ', '\t'])
            .split(|c: char| !(c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~/".contains(c)))
            .next()
            .unwrap_or_default();
        SCRIPT_AND_STYLE_TYPES
            .iter()
            .any(|t| t.eq_ignore_ascii_case(essence))
    })
}

/// The `Content-Type` to serve a fact with: the stored one, or
/// [`DEFAULT_FACT_CONTENT_TYPE`] when it is `None`, blank, or not a value a
/// header can carry, or [`INERT_FACT_CONTENT_TYPE`] when it is a script's or a
/// style sheet's. The fact stores don't check the type a producer gives.
fn to_served_content_type(stored: Option<&str>) -> HeaderValue {
    let Some((stored, value)) = stored
        .filter(|t| !t.trim_matches([' ', '\t']).is_empty())
        .and_then(|t| Some((t, HeaderValue::from_str(t).ok()?)))
    else {
        return HeaderValue::from_static(DEFAULT_FACT_CONTENT_TYPE);
    };
    if is_script_or_style_type(stored) {
        HeaderValue::from_static(INERT_FACT_CONTENT_TYPE)
    } else {
        value
    }
}

/// State for the fact-serving routers.
#[derive(Clone)]
pub struct FactServingRouteState {
    /// The front door both routes check a request at — the origin check, then
    /// the credential walk under the consumer's session cookie name, its
    /// daemon-token state honored on both — and the pool for the `fact` /
    /// `cell` reads.
    pub gate: AuthGate,
    /// Absolute path of the facts directory (the dev/test disk-stream root).
    pub facts_dir: PathBuf,
    /// When set, external facts emit `X-Accel-Redirect: {prefix}<shard>/<rest>`
    /// (production); when unset, they stream from `facts_dir` (dev / tests). An
    /// [`XAccelConfig`](crate::nginx::XAccelConfig) can only be built by proving
    /// its nginx location is `internal;` and carries the fact hardening headers,
    /// so enabling X-Accel here structurally requires the fail-loud boot check.
    pub x_accel: Option<crate::nginx::XAccelConfig>,
}

impl std::fmt::Debug for FactServingRouteState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FactServingRouteState")
            .field("facts_dir", &self.facts_dir)
            .field("x_accel", &self.x_accel)
            .finish_non_exhaustive()
    }
}

/// The cell-scoped per-reference route: `GET /api/cells/{cell_id}/facts/{hash}`.
///
/// Merge at the app root (it carries its full `/api/...` path, like the audit
/// SSE router).
pub fn cell_fact_router(state: FactServingRouteState) -> Router {
    Router::new()
        .route("/api/cells/{cell_id}/facts/{hash}", get(cell_fact_handler))
        .with_state(state)
}

/// The admin-only bare-hash route: `GET /api/facts/{hash}`.
pub fn bare_fact_router(state: FactServingRouteState) -> Router {
    Router::new()
        .route("/api/facts/{hash}", get(bare_fact_handler))
        .with_state(state)
}

/// Both fact-serving routes (the default mount).
///
/// The cell-scoped per-reference read + the admin-only bare-hash read. Bundling
/// adds zero non-admin surface — the bare-hash route is admin-gated.
pub fn fact_routers(state: FactServingRouteState) -> Router {
    cell_fact_router(state.clone()).merge(bare_fact_router(state))
}

/// Handler for `GET /api/cells/{cell_id}/facts/{hash}` — per-reference read.
///
/// Both path params are decoded strictly as strings ([`RouteParams`], whose
/// refusal of an escape that doesn't decode is the flat 400
/// `invalid_route_params`) and judged here rather than by a typed
/// deserialize: the TS twin declares `params: object({cell_id: Uuid,
/// hash: FactHashSchema})`, so `cell_id` has to take the wire UUID grammar rather than
/// `Uuid::parse_str`'s wider one, and `hash` the `FactHashSchema` grammar
/// ([`ContentHash::parse_fact_hash`]). The grammar takes the max UUID in any
/// case, as the twin's `Uuid` does; it names no cell, so it is a 404.
async fn cell_fact_handler(
    State(state): State<FactServingRouteState>,
    RouteParams((cell_id_str, hash_str)): RouteParams<(String, String)>,
    client_ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
) -> Response {
    // The gate's origin check first (module doc, "The origin check").
    let origin = match state.gate.check_origin(&headers) {
        Ok(origin) => origin,
        Err(refused) => return refused,
    };

    // Params next — the TS phase order, and ahead of the pool
    // checkout either way. The body is the same flat 400 the twin's
    // `spec.params` validation emits, so a consumer can put these routes on
    // the round-trip-validated surface and have both backends answer alike.
    let Some(cell_id) = parse_wire_uuid(&cell_id_str) else {
        return invalid_route_params_response();
    };
    let Ok(hash) = ContentHash::parse_fact_hash(&hash_str) else {
        return invalid_route_params_response();
    };

    // Resolve the caller **before** checking a client out of the pool: the
    // builder takes the pool (its credential walk and its actor reads each
    // need a connection), so doing it while holding one would have every
    // in-flight request on this route reserve two — a pool-exhaustion deadlock
    // under concurrency. It is also the TS phase order, where the session
    // middleware resolves the credential ahead of the handler body.
    //
    // Unauthenticated / multi-actor / narrowed-token callers resolve to `None`
    // and are admitted only by a public cell. A fault answers per its kind: the credential
    // walk's 503 (checkout) or plain-text 500 (query), the caller checkout's
    // flat 503, or the flat 500 for the actor and role-grant reads.
    // The twin reads the actor after the cell, so with those reads failing it
    // answers a missing cell's 404 where this answers the 500.
    let client_ip = ClientIp::as_str_or_unresolved(client_ip.as_ref());
    let req_ctx = match state.gate.public_request_context(origin, client_ip).await {
        Ok(req_ctx) => req_ctx,
        Err(fault) => return fault.into_response(),
    };

    let client = match state.gate.pool.get().await {
        Ok(c) => c,
        Err(e) => return fuz_http::db_unavailable_response_with_source("cell_fact: pool get", &e),
    };

    // Resolve the named cell with the caller's standing on it, in one read.
    // Per-reference view check — scoped to *this* cell only. It runs before the
    // edge check, so a cell the caller can't view does the same work, and
    // answers the same 404 as a missing or soft-deleted one, whether or not it
    // references the hash — the edge stays unobservable to a non-viewer.
    let read = match query_cell_for_caller(&client, req_ctx.as_ref(), cell_id).await {
        Ok(read) => read,
        Err(e) => {
            return fuz_http::internal_error_response_with_source("cell_fact: cell read", &e);
        }
    };
    let cell = match read {
        Some(read) if read.access != CellAccess::None => read.cell,
        // 404 (not 403) so an unviewable cell→fact edge doesn't leak.
        _ => return StatusCode::NOT_FOUND.into_response(),
    };

    // The cell→fact edge: the cell must actually reference the hash. Missing
    // edge → 404 (masked), never "exists elsewhere".
    let hash_prefixed = hash.to_prefixed();
    let edge_present = cell
        .refs
        .as_ref()
        .is_some_and(|refs: &Vec<String>| refs.iter().any(|r| r == &hash_prefixed));
    if !edge_present {
        return StatusCode::NOT_FOUND.into_response();
    }

    serve_fact_bytes(&client, &hash, &state).await
}

/// Handler for `GET /api/facts/{hash}` — admin-only bare-hash read.
///
/// Phase order matches the TS pipeline: params (hash) → query shape → 401 →
/// token scope → acting resolution → 403 role. The TS twin declares
/// `query: object({acting: ActingActor})`, so an unknown query key or
/// a malformed `acting` is a 400 `invalid_query_params` **before** auth
/// resolves — the query is read as raw pairs (first occurrence wins on a
/// duplicated key, like Hono's `c.req.query()`) so a duplicated `acting`
/// never trips axum's pre-handler derived-serde "duplicate field" reject.
///
/// Every denial is the flat `{error}` body the TS guard emits: 401
/// `authentication_required`, 403 `token_scope_required` for a narrowed token,
/// 403 `insufficient_permissions` carrying `required_roles`.
async fn bare_fact_handler(
    State(state): State<FactServingRouteState>,
    RouteParams(hash_str): RouteParams<String>,
    RawQuery(query): RawQuery,
    client_ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
) -> Response {
    // The gate's origin check first (module doc, "The origin check").
    let origin = match state.gate.check_origin(&headers) {
        Ok(origin) => origin,
        Err(refused) => return refused,
    };

    // Malformed hash → the flat 400 `invalid_route_params`, as on the
    // cell-scoped route above.
    let Ok(hash) = ContentHash::parse_fact_hash(&hash_str) else {
        return invalid_route_params_response();
    };

    // Query shape before auth — the TS phase order (params → query → 401),
    // every escape in it decoded strictly first.
    let Ok(query_pairs) = read_query_pairs(query.as_deref()) else {
        return invalid_query_params_response();
    };
    if let Err(resp) = reject_unknown_query_keys(&query_pairs, &["acting"]) {
        return resp;
    }
    let acting = match parse_acting_query(query_first(&query_pairs, "acting")) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    // Authed path: resolve credentials (cookie / bearer / daemon-token).
    let client_ip = ClientIp::as_str_or_unresolved(client_ip.as_ref());
    // the bearer leg records `client_ip` as `api_token.last_used_ip`
    let auth = match state.gate.resolve_credential(origin, client_ip).await {
        Ok(Some(auth)) => auth,
        Ok(None) => return fuz_http::authentication_required_response(),
        Err(fault) => return fault.into_response(),
    };

    // Token-scope surface gate (rule 3) — a narrowed token gets no bare-hash
    // read. This route serves *any* stored fact by hash with no per-reference
    // cell check (that is `cell_fact_router`'s job), so it is the broad
    // capability of the pair; gating it here keeps a narrowed token to the
    // cell-scoped route its RPC methods can actually justify.
    if !auth.scope().admits_non_rpc_surface() {
        return fuz_auth::token_scope_surface_denied_response(
            fuz_auth::TokenSurface::FactBare.capability(),
        );
    }

    let client = match state.gate.pool.get().await {
        Ok(c) => c,
        Err(e) => return fuz_http::db_unavailable_response_with_source("bare_fact: pool get", &e),
    };

    // Admin check, honoring `?acting=` for multi-actor admins. No actor comes
    // out of the credential walk — it resolves account-grain identity
    // only — so the actor is bound here: a single-actor account auto-picks
    // its sole actor, and `acting`, when present, names the actor on the
    // account whose global grants decide. The denials are the ones
    // `fuz_db_admin` and `fuz_realtime`'s audit stream answer.
    if let Err(refusal) =
        require_acting_role(&client, &auth.account, acting, ROLE_ADMIN, "bare_fact").await
    {
        return refusal;
    }

    serve_fact_bytes(&client, &hash, &state).await
}

/// Serve a fact's bytes by hash, **after** the caller has been authorized.
///
/// The shared tail of both routes — it never re-checks authz, so it MUST only
/// run once the caller is admitted. Embedded bytes stream from the PG row;
/// external facts emit `X-Accel-Redirect` (production) or stream from disk
/// (dev/test). 404 when the fact is absent or its embedded bytes have vanished
/// (a race), so the shape is identical whether the fact is genuinely absent or
/// merely unviewable.
async fn serve_fact_bytes<C: GenericClient + ?Sized>(
    client: &C,
    hash: &ContentHash,
    state: &FactServingRouteState,
) -> Response {
    let meta = match query_get_fact_meta(client, hash).await {
        Ok(Some(m)) => m,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return fuz_http::internal_error_response_with_source("serve_fact: get_meta", &e),
    };
    let content_type = to_served_content_type(meta.content_type.as_deref());

    let Some(external_url) = meta.external_url else {
        // Embedded — bytes live in the PG row.
        let row = match query_get_fact(client, hash).await {
            Ok(Some(r)) => r,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(e) => {
                return fuz_http::internal_error_response_with_source("serve_fact: get_fact", &e);
            }
        };
        let Some(bytes) = row.bytes else {
            // Race: meta said embedded but bytes vanished. Treat as not-found.
            tracing::warn!(hash = %hash.to_prefixed(), "serve_fact: embedded bytes missing (meta said embedded)");
            return StatusCode::NOT_FOUND.into_response();
        };
        return body_response(Body::from(bytes), content_type, meta.size, None);
    };

    // External — defense-in-depth re-validate the URL before trusting it to
    // address the filesystem / nginx: its shape, then that it is this hash's
    // own address (module doc, "Defense-in-depth"). The URL is not echoed: the
    // column is free text.
    let Some(parsed) = parse_file_fact_url(&external_url) else {
        tracing::error!(hash = %hash.to_prefixed(), "serve_fact: rejecting malformed external_url");
        return StatusCode::NOT_FOUND.into_response();
    };
    if !parsed.addresses(hash) {
        tracing::error!(hash = %hash.to_prefixed(), "serve_fact: rejecting an external_url that addresses another fact");
        return StatusCode::NOT_FOUND.into_response();
    }

    if let Some(x_accel) = state.x_accel.as_ref() {
        // Production: hand off to nginx via the validated `internal;` facts location.
        // nginx answers with that location's own `add_header` set, not this
        // response's hardening headers, which is why the validator requires the
        // fact pair there.
        let redirect = format!(
            "{}{}/{}",
            x_accel.redirect_prefix(),
            parsed.shard,
            parsed.rest
        );
        return body_response(Body::empty(), content_type, meta.size, Some(&redirect));
    }

    // Dev / tests: stream from disk.
    let path = fact_disk_join(&state.facts_dir, &parsed);
    match tokio::fs::File::open(&path).await {
        Ok(file) => {
            let stream = tokio_util::io::ReaderStream::new(file);
            body_response(Body::from_stream(stream), content_type, meta.size, None)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            let error: &(dyn std::error::Error + 'static) = &e;
            tracing::error!(error, path = %path.display(), "serve_fact: disk open");
            fuz_http::internal_error_response()
        }
    }
}

/// Build a 200 response with the fact headers. `x_accel_redirect`, when set,
/// is emitted as `X-Accel-Redirect` (the body is then empty — nginx serves the
/// bytes); a value the header can't carry answers a logged 500 instead.
/// `Content-Disposition` is deliberately **not** set — facts serve
/// inline (e.g. images render in-page) — but the untrusted-content hardening
/// headers (`X-Content-Type-Options: nosniff` +
/// `Content-Security-Policy: default-src 'none'; sandbox`) are always set, so a
/// fact stored as `text/html` (or sniffable to it) can't execute as stored XSS.
/// The single funnel for every served-fact branch, twin of the TS
/// `serve_fact_route.ts`. On the embedded and disk-stream branches these
/// hardening headers are the ones the client gets; on the `X-Accel-Redirect`
/// branch nginx replaces them with the internal facts location's own
/// `add_header` set, which must carry the same pair (the X-Accel validator
/// enforces it).
fn body_response(
    body: Body,
    content_type: HeaderValue,
    size: i64,
    x_accel_redirect: Option<&str>,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, content_type);
    if let Ok(len) = HeaderValue::from_str(&size.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(CACHE_CONTROL),
    );
    // untrusted-content hardening, see `fact_security_headers` — on the
    // X-Accel branch nginx serves the location's own copy of this pair
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(FACT_X_CONTENT_TYPE_OPTIONS),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(FACT_CONTENT_SECURITY_POLICY),
    );
    if let Some(redirect) = x_accel_redirect {
        // Unreachable for a validated prefix and a hex path, but a value the
        // header can't carry must not answer 200 with the empty body.
        match HeaderValue::from_str(redirect) {
            Ok(value) => {
                headers.insert(HeaderName::from_static("x-accel-redirect"), value);
            }
            Err(e) => {
                let error: &(dyn std::error::Error + 'static) = &e;
                tracing::error!(
                    error,
                    redirect,
                    "serve_fact: invalid X-Accel-Redirect value"
                );
                return fuz_http::internal_error_response();
            }
        }
    }
    (StatusCode::OK, headers, body).into_response()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    use super::{
        FactServingRouteState, HeaderValue, StatusCode, bare_fact_router, body_response,
        cell_fact_router, to_served_content_type,
    };

    /// A redirect the header can't carry answers a logged 500, never a 200
    /// with the empty body nginx was meant to fill.
    #[test]
    fn an_invalid_x_accel_redirect_answers_500() {
        let response = body_response(
            Body::empty(),
            HeaderValue::from_static("text/plain"),
            1,
            Some("/facts/ab\ncd"),
        );
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response.headers().get("x-accel-redirect").is_none());
    }

    /// A script's or a style sheet's type is served as `text/plain` however it
    /// is spelled, a type a header can't carry as `application/octet-stream`,
    /// and any other type as stored.
    #[test]
    fn a_stored_type_is_served_by_the_rule_for_scripts_and_style_sheets() {
        const INERT: &str = "text/plain";
        const DEFAULT: &str = "application/octet-stream";
        for script_or_style in super::SCRIPT_AND_STYLE_TYPES {
            for stored in [
                script_or_style.to_owned(),
                script_or_style.to_ascii_uppercase(),
                format!(" {script_or_style}\t; charset=utf-8"),
                format!("{script_or_style};"),
                format!("{script_or_style} charset=utf-8"),
                format!("{script_or_style}\t(x)"),
                format!("image/png, {script_or_style}"),
                format!("{script_or_style},*/*"),
            ] {
                assert_eq!(to_served_content_type(Some(&stored)), INERT, "{stored:?}");
            }
        }
        for (stored, served) in [
            (None, DEFAULT),
            (Some(""), DEFAULT),
            (Some("\t "), DEFAULT),
            (Some("text/javascript\n"), DEFAULT),
            (Some("text/javascript, \n"), DEFAULT),
            (Some("text/typescript"), "text/typescript"),
            (Some("text/javascript2"), "text/javascript2"),
            (Some("application/json"), "application/json"),
            (Some("text/xsl"), "text/xsl"),
            (Some("image/svg+xml"), "image/svg+xml"),
            (
                Some("image/png; name=\"text/css\""),
                "image/png; name=\"text/css\"",
            ),
        ] {
            assert_eq!(to_served_content_type(stored), served, "{stored:?}");
        }
    }

    /// A route state over a **lazily-created** pool: `fuz_db::create_pool`
    /// parses the URL and builds the deadpool manager without dialing, so a
    /// refusal that precedes the first checkout — which every params rejection
    /// does, by contract — is drivable with no database. So is the checkout
    /// itself failing: nothing listens on the port the URL names. Anything
    /// that reaches a query belongs in the `tests/serve.rs` suite instead, on
    /// a test database of its own.
    fn no_db_state() -> FactServingRouteState {
        FactServingRouteState {
            gate: fuz_testing::testing_auth_gate(fuz_testing::unreachable_pool()),
            facts_dir: PathBuf::from("/nonexistent-facts-dir"),
            x_accel: None,
        }
    }

    /// Anonymous GET: status, `Content-Type`, body.
    async fn get(router: axum::Router, uri: &str) -> (StatusCode, Option<String>, String) {
        let response = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("router responds");
        let status = response.status();
        let content_type = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .map(|v| v.to_str().expect("content-type is ascii").to_owned());
        let (_, body) = fuz_testing::response_text(response).await;
        (status, content_type, body)
    }

    async fn get_body(router: axum::Router, uri: &str) -> (StatusCode, String) {
        let (status, _, body) = get(router, uri).await;
        (status, body)
    }

    /// A GET carrying `origin`: status and body.
    async fn get_with_origin(
        router: axum::Router,
        uri: &str,
        origin: &str,
    ) -> (StatusCode, String) {
        let response = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header(axum::http::header::ORIGIN, origin)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("router responds");
        fuz_testing::response_text(response).await
    }

    /// Both routes refuse a foreign `Origin` with the flat `forbidden_origin`
    /// 403 **first** — ahead of the params gate (malformed params beside it
    /// still answer 403) and of any pool work (the pool never dials). An
    /// allowed origin falls through to the next gate's answer.
    #[tokio::test]
    async fn both_routes_refuse_a_foreign_origin_before_any_other_gate() {
        const FORBIDDEN: &str = r#"{"error":"forbidden_origin"}"#;
        let valid_hash = format!("blake3:{}", "0".repeat(64));
        let valid_cell_id = "3f8a1c2e-1234-4abc-9def-0123456789ab";
        let cases = [
            (
                cell_fact_router(no_db_state()),
                format!("/api/cells/{valid_cell_id}/facts/{valid_hash}"),
            ),
            (
                cell_fact_router(no_db_state()),
                "/api/cells/not-a-uuid/facts/not-a-hash".to_owned(),
            ),
            (
                bare_fact_router(no_db_state()),
                format!("/api/facts/{valid_hash}"),
            ),
            (
                bare_fact_router(no_db_state()),
                "/api/facts/not-a-hash?foo=1".to_owned(),
            ),
        ];
        for (router, uri) in cases {
            assert_eq!(
                get_with_origin(router, &uri, "https://evil.example").await,
                (StatusCode::FORBIDDEN, FORBIDDEN.to_owned()),
                "{uri}"
            );
        }
        // the allowed origin reaches the bare route's 401
        assert_eq!(
            get_with_origin(
                bare_fact_router(no_db_state()),
                &format!("/api/facts/{valid_hash}"),
                fuz_testing::TESTING_ALLOWED_ORIGIN,
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }

    /// A pool that cannot be checked out answers the spine's flat 503 on the
    /// cell-scoped route — status, `Content-Type`, and body byte for byte, the
    /// envelope the bare-hash route gives the same failure. An anonymous
    /// caller with well-formed params is what reaches the checkout: resolving
    /// no credential touches no connection.
    #[tokio::test]
    async fn cell_route_pool_failure_answers_the_flat_503() {
        let uri = format!(
            "/api/cells/3f8a1c2e-1234-4abc-9def-0123456789ab/facts/blake3:{}",
            "0".repeat(64)
        );
        let (status, content_type, body) = get(cell_fact_router(no_db_state()), &uri).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(content_type.as_deref(), Some("application/json"));
        assert_eq!(body, r#"{"error":"service_unavailable"}"#);
    }

    /// A nameless query pair is not an unknown key on the bare-hash route: the
    /// request clears the query gate and is answered by the next one, the 401
    /// an anonymous caller gets with no query at all. An undeclared key beside
    /// it is still refused at the query gate, and `acting` is still read.
    #[tokio::test]
    async fn bare_route_ignores_a_nameless_query_pair() {
        const UNAUTHENTICATED: &str = r#"{"error":"authentication_required"}"#;
        const INVALID_QUERY: &str = r#"{"error":"invalid_query_params"}"#;
        let base = format!("/api/facts/blake3:{}", "0".repeat(64));
        let cases = [
            ("", StatusCode::UNAUTHORIZED, UNAUTHENTICATED),
            ("?=x", StatusCode::UNAUTHORIZED, UNAUTHENTICATED),
            ("?=", StatusCode::UNAUTHORIZED, UNAUTHENTICATED),
            (
                "?=x&acting=3f8a1c2e-1234-4abc-9def-0123456789ab",
                StatusCode::UNAUTHORIZED,
                UNAUTHENTICATED,
            ),
            ("?=x&foo=1", StatusCode::BAD_REQUEST, INVALID_QUERY),
            (
                "?=x&acting=not-a-uuid",
                StatusCode::BAD_REQUEST,
                INVALID_QUERY,
            ),
        ];
        for (query, expected_status, expected_body) in cases {
            let uri = format!("{base}{query}");
            let (status, body) = get_body(bare_fact_router(no_db_state()), &uri).await;
            assert_eq!(status, expected_status, "{uri}");
            assert_eq!(body, expected_body, "{uri}");
        }
    }

    /// The params refusal is the spine's flat `invalid_route_params` envelope,
    /// pinned **byte-for-byte** on both routes and on both path params.
    ///
    /// The TS twin declares `params: object({cell_id: Uuid, hash:
    /// FactHashSchema})` and answers that body from its params middleware, so a
    /// consumer mounting these routes on the round-trip-validated surface gets
    /// the same bytes from either backend. A `Value` comparison would pass on a
    /// reordered or whitespace-padded body; the string won't.
    #[tokio::test]
    async fn malformed_path_params_answer_the_flat_invalid_route_params_body() {
        const EXPECTED: &str = r#"{"error":"invalid_route_params"}"#;
        let valid_hash = format!("blake3:{}", "0".repeat(64));
        let valid_cell_id = "3f8a1c2e-1234-4abc-9def-0123456789ab";
        let cases = [
            // Cell-scoped route: each param malformed in turn.
            (
                cell_fact_router(no_db_state()),
                format!("/api/cells/{valid_cell_id}/facts/not-a-hash"),
            ),
            (
                cell_fact_router(no_db_state()),
                format!("/api/cells/not-a-uuid/facts/{valid_hash}"),
            ),
            // The wire grammar, not `Uuid::parse_str`'s: the hyphenless
            // spelling of a real id parses for Rust and Postgres, and is
            // refused by the TS twin.
            (
                cell_fact_router(no_db_state()),
                format!(
                    "/api/cells/{}/facts/{valid_hash}",
                    valid_cell_id.replace('-', "")
                ),
            ),
            // The `FactHashSchema` grammar: uppercase hex, and the other
            // algorithms `ContentHash` knows.
            (
                cell_fact_router(no_db_state()),
                format!("/api/cells/{valid_cell_id}/facts/blake3:{}", "A".repeat(64)),
            ),
            (
                cell_fact_router(no_db_state()),
                format!("/api/cells/{valid_cell_id}/facts/sha256:{}", "0".repeat(64)),
            ),
            (
                cell_fact_router(no_db_state()),
                format!(
                    "/api/cells/{valid_cell_id}/facts/sha512:{}",
                    "0".repeat(128)
                ),
            ),
            // Digest length, either side of the bound.
            (
                cell_fact_router(no_db_state()),
                format!("/api/cells/{valid_cell_id}/facts/blake3:{}", "0".repeat(63)),
            ),
            (
                cell_fact_router(no_db_state()),
                format!("/api/cells/{valid_cell_id}/facts/blake3:{}", "0".repeat(65)),
            ),
            // Bare-hash route — the same grammar, the same refusal.
            (
                bare_fact_router(no_db_state()),
                "/api/facts/not-a-hash".to_owned(),
            ),
            (
                bare_fact_router(no_db_state()),
                format!("/api/facts/blake3:{}", "A".repeat(64)),
            ),
            (
                bare_fact_router(no_db_state()),
                format!("/api/facts/sha256:{}", "0".repeat(64)),
            ),
            (
                bare_fact_router(no_db_state()),
                format!("/api/facts/sha512:{}", "0".repeat(128)),
            ),
            (
                bare_fact_router(no_db_state()),
                format!("/api/facts/blake3:{}", "0".repeat(63)),
            ),
            (
                bare_fact_router(no_db_state()),
                format!("/api/facts/blake3:{}", "0".repeat(65)),
            ),
        ];
        for (router, uri) in cases {
            let (status, body) = get_body(router, &uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(body, EXPECTED, "{uri}");
        }
    }
}
