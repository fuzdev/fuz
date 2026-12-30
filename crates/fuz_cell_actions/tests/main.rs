//! `fuz_cell_actions`'s integration tests, one binary: each file beside this one is a
//! module of it, declared here (`cargo xtask check-release` refuses one that
//! isn't). A binary a file would link the spine and pglet once each. One file's tests run by its module: `cargo test -p fuz_cell_actions --test
//! suite cell_authz::`.

mod cell_authz;
mod cell_delete_scope_lock;
mod cell_delete_scope_teardown;
mod cell_nonce;
mod common;
mod find_paging_census;
mod id_access_census;
mod id_seeding;
mod pool_census;
mod rate_limit_census;
