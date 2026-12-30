//! `fuz_cell`'s integration tests, one binary: each file beside this one is a
//! module of it, declared here (`cargo xtask check-release` refuses one that
//! isn't). A binary a file would link the spine and pglet once each. One file's tests run by its module: `cargo test -p fuz_cell --test
//! suite cell_access_sql::`.

mod cell_access_sql;
mod cell_crud;
mod cell_for_caller;
mod cell_page_bytes;
mod cell_purge_races;
mod cell_relations;
mod cell_scope;
mod columns;
mod common;
