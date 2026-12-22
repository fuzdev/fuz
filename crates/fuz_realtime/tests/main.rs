//! `fuz_realtime`'s integration tests, one binary: each file beside this one is a
//! module of it, declared here (`xtask`'s `tests/test_modules.rs` holds that
//! none is missing). A binary a file would link the spine and pglet once
//! each. One file's tests run by its module: `cargo test -p fuz_realtime --test
//! suite audit_stream::`.

mod audit_stream;
mod common;
mod connection_registry;
mod realtime_closer;
mod shutdown;
mod sse;
mod sse_credential_deadline;
mod sse_revocation;
