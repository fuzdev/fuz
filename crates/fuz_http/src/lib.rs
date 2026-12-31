//! `fuz_http` — HTTP framework primitives for the fuz spine.
//!
//! Twin of `fuz_app`'s TypeScript `http/` subsystem (JSON-RPC envelopes +
//! error taxonomy, the flat-REST error bodies in `rest_error`, origin
//! verification, the CORS simple-request gate, trusted-proxy + XFF
//! resolution, body-size limits, the raw-query helpers in `query`, the
//! JSON-body decoder in `json_body`, readiness + lifecycle, request
//! tracing); the twins converge on the better shape and match observably.
//! The origin allowlist grammar is shared with the TS twin entry for entry.
//! `host` (the DNS-rebinding gate) is the twin of `fuz_app`'s `http/host.ts`;
//! `request_headers` and `request_target` are the twins of its strict readers
//! of the same names.
//!
//! An input-validation refusal ([`invalid_input_params`]) answers the generic
//! `invalid params` and logs what was refused at `debug`
//! (`RUST_LOG=fuz_http=debug`); that log line can include raw input values.
//!
//! ## Public surface
//!
//! Modules are deep-importable; `lib.rs` only re-exports the canonical
//! API. A server assembles its router through [`compose_stack`] — the one
//! composition root, which owns the layer order and the defaults — and
//! composes `axum::Router`s with the other primitives inside its groups. The
//! result is a [`GatedRouter`], closed to further routes or layers, and
//! [`serve_with_shutdown`] serves nothing else.
//!
//! ## Mount ordering
//!
//! [`compose_stack`] applies the layers in one fixed order, outermost first:
//! tracing and the panic catch around the whole router, then per group the
//! body cap ahead of the host and origin gates (so a declared `Content-Length`
//! over the group's cap answers `413` whatever its origin, as on the TS
//! spine), with `client_ip_middleware` innermost. The order, the defaults,
//! and the opt-outs are [`stack`]'s module doc.
//!
//! ## `RouteSpec` / `AppSurface` intentionally absent
//!
//! `fuz_app`'s data-driven `RouteSpec` doesn't port to Rust. `axum`'s
//! `Router` + typed extractors achieve the declarative shape natively.
//! `AppSurface` (runtime route-walker) has no Rust twin; no Rust consumer
//! needs runtime surface introspection.

// === trusted proxy + IP ===
pub mod ip_canonical;
pub mod ip_resolve;
pub mod parsed_proxy;
pub mod proxy;

// === request-source verification: origin, host, CORS simple requests ===
pub mod host;
pub mod origin;
pub mod origin_wildcard;
pub mod request_headers;
pub mod simple_request;

// === detached writes, drained at shutdown ===
pub mod background_writes;

pub use background_writes::{BackgroundWrites, FinishPastCommit, panic_message};

// === JSON-RPC envelope + errors ===
pub mod jsonrpc;
pub mod jsonrpc_error;

// === hand-decoded params: field helpers, wire-UUID grammar, the input shape ===
pub mod params;

// === strict typed-params decoding (the `optional`-refuses-null half) ===
pub mod strict_params;

// === flat-REST error responses ===
pub mod rest_error;

// === query-string shape (TS-twin duplicate/unknown-key semantics) ===
pub mod query;

// === the request target decoded strictly: the query pairs, the path params ===
pub mod request_target;

// === JSON request bodies (TS-twin `invalid_json_body` / `invalid_request_body`) ===
pub mod inbound_body;
pub mod inbound_budget;
pub mod json_body;
pub mod json_scan;

// === JSON response bodies ===
pub mod json_response;

// === JS `trim` whitespace, for inputs the TS twin trims ===
pub mod js_whitespace;

// === request body size limit ===
pub mod body_limit;

// === readiness probe (schema-drift deploy gate) ===
pub mod ready;

// === graceful-shutdown lifecycle ===
pub mod lifecycle;

// === server env ===
pub mod server_env;

// === request tracing ===
pub mod tracing_layer;

// === the composition root: route groups behind the gates, in one order ===
pub mod cookie_clear;
pub mod stack;

// === the gate layers driven one at a time, which only this crate can name ===
#[cfg(test)]
mod proxy_integration;

// -- Public API re-exports ---------------------------------------------------

pub use body_limit::{DEFAULT_BODY_LIMIT_BYTES, read_content_length};
pub use cookie_clear::CookieClearHook;
pub use host::{
    ERROR_FORBIDDEN_HOST, HOST_REFUSAL_WARN_INTERVAL, forbidden_host_response,
    format_host_refusal_warning, is_loopback_host,
};
pub use inbound_body::{INBOUND_BODY_READ_TIMEOUT, InboundBody, InboundBodyRefusal};
pub use inbound_budget::{
    INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN, INBOUND_BYTES_BUDGET_PER_PROCESS, InboundBytesBudget,
    InboundBytesCharge, JSON_TOKEN_HEAP_BYTES, inbound_bytes_budget_per_connection, inbound_charge,
    inbound_charge_max,
};
pub use ip_canonical::{IpFamily, normalize_ip, rate_limit_ip_key, validate_ip_strict};
pub use ip_resolve::{ClientIp, UNRESOLVED_CLIENT_IP, forwarded_for_value, resolve_client_ip};
pub use js_whitespace::trim_js_whitespace;
pub use json_body::{SAFE_INTEGER_MAX, decode_json_text, parse_json_body};
pub use json_response::Json;
pub use json_scan::{MAX_JSON_TOKENS, count_json_tokens};
pub use jsonrpc::{
    Classified, JSONRPC_VERSION, JsonrpcErrorResponse, JsonrpcNotification, JsonrpcRequest,
    JsonrpcResponse, classify, error_response, jsonrpc_error_http_response, notification,
    request_frame, success_response,
};
pub use jsonrpc_error::{
    BASE_JSONRPC_ERROR_CODES, ConsumerErrorCode, DB_UNAVAILABLE_MESSAGE,
    INBOUND_BUDGET_EXHAUSTED_MESSAGE, INTERNAL_ERROR_MESSAGE, INVALID_PARAMS_MESSAGE, JsonrpcError,
    JsonrpcErrorCode, UnknownJsonrpcErrorCode, conflict, consumer_error, db_unavailable,
    db_unavailable_with_source, forbidden, inbound_budget_exhausted, internal_error,
    internal_error_with_logged_context, internal_error_with_public_message,
    internal_error_with_source, invalid_input_params, invalid_params, invalid_request,
    is_unavailable_in_chain, jsonrpc_error_code_to_http_status, method_not_found, not_found,
    parse_error, queue_overflow, rate_limited, request_cancelled, service_unavailable, timeout,
    unauthenticated, validation_error,
};
pub use lifecycle::{
    CancellationToken, DEFAULT_DRAIN_TIMEOUT, HEADER_READ_TIMEOUT, SHUTDOWN_CLOSE_TIMEOUT,
    ServeDuties, ServeShutdown, ShutdownCloser, ShutdownFuture, Upkeep, WRITE_PROGRESS_TIMEOUT,
    serve_with_shutdown, shutdown_token, spawn_periodic,
};
pub use origin::{
    ALLOWED_ORIGINS_SEPARATOR, AllowedOrigins, AllowedOriginsError, AllowedOriginsErrors,
    ERROR_FORBIDDEN_ORIGIN, HostWildcard, OriginPattern, OriginPatternError, OriginWildcard,
    forbidden_origin_response,
};
pub use origin_wildcard::{
    ALLOW_ORIGIN_WILDCARDS_VAR, OriginWildcardOptions, admit_origin_wildcards,
    origin_wildcard_warning, parse_allow_origin_wildcards,
};
pub use params::{
    ERROR_PARAMS_NUL, ERROR_PARAMS_PROTO_KEY, InputShape, JsonValueScan, as_integral_i64,
    deserialize_nullish_wire_int, deserialize_nullish_wire_uuid, deserialize_optional_wire_int,
    deserialize_optional_wire_uuid, deserialize_optional_wire_uuid_vec, deserialize_wire_int,
    deserialize_wire_uuid, deserialize_wire_uuid_vec, is_valid_uuid, parse_optional_bool_param,
    parse_optional_enum_param, parse_optional_i64_param, parse_optional_str_param,
    parse_optional_uuid_param, parse_str_param, parse_uuid_param, parse_wire_uuid,
    reject_null_keys, reject_unknown_keys, require_text_len, require_void_params, scan_json_value,
    serialize_result,
};
pub use parsed_proxy::{ParsedProxy, ProxyParseError};
pub use proxy::{is_trusted_ip, parse_proxy_entry, parse_proxy_list};
pub use query::{query_first, reject_unknown_query_keys};
pub use ready::{READY_ANSWER_TTL, ReadyRouteState, ready_router};
pub use request_headers::{
    HeaderRead, is_browser_context, read_content_type, read_host, read_origin, single_line,
    trim_optional_whitespace,
};
pub use request_target::{PercentDecodeError, RouteParams, read_path_segment, read_query_pairs};
pub use rest_error::{
    ERROR_AUTHENTICATION_REQUIRED, ERROR_INSUFFICIENT_PERMISSIONS, ERROR_INTERNAL_ERROR,
    ERROR_INVALID_JSON_BODY, ERROR_INVALID_QUERY_PARAMS, ERROR_INVALID_REQUEST_BODY,
    ERROR_INVALID_ROUTE_PARAMS, ERROR_METHOD_NOT_ALLOWED, ERROR_PAYLOAD_TOO_LARGE,
    ERROR_ROLE_REVOKED, ERROR_ROUTE_NOT_FOUND, ERROR_SERVICE_UNAVAILABLE,
    audit_emit_failed_response, authentication_required_response, db_unavailable_response,
    db_unavailable_response_with_source, inbound_budget_exhausted_response,
    insufficient_permissions_response, internal_error_response,
    internal_error_response_with_source, invalid_json_body_response, invalid_query_params_response,
    invalid_request_body_response, invalid_route_params_response, method_not_allowed_response,
    payload_too_large_response, rest_error_response, route_not_found_response,
};
pub use server_env::{
    ALLOWED_ORIGINS_VAR, BaseServerEnv, DB_AUDIT_CHECKOUT_TIMEOUT_VAR, DB_CHECKOUT_TIMEOUT_MAX_MS,
    DB_CHECKOUT_TIMEOUT_VAR, EnvLookup, ServerEnvError, TRUSTED_PROXIES_VAR, env_value_excerpt,
    parse_bootstrap_token_path, parse_checkout_timeout, parse_port_var,
};
pub use simple_request::{
    ERROR_UNSUPPORTED_CONTENT_TYPE, is_cors_simple_content_type, is_json_content_type,
    unsupported_content_type_response,
};
#[cfg(any(test, feature = "test_router_access"))]
pub use stack::TEST_PEER;
pub use stack::{BodyCap, GatedRouter, OriginScope, RouteGroup, StackOptions, compose_stack};
pub use strict_params::{parse_strict_params, parse_strict_params_allowing_null};
