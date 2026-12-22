//! `fuz_actions`'s integration tests, one binary: each file beside this one is a
//! module of it, declared here (`cargo xtask check-release` refuses one that
//! isn't). A binary a file would link the spine and pglet once each. One
//! file's tests run by its module:
//! `cargo test -p fuz_actions --test suite assemble_action_registry::`.

mod assemble_action_registry;
mod common;
mod db_timeouts;
mod dispatch_past_commit;
mod no_db_dispatch;
mod none_limiter_banner;
mod perform_action;
mod perform_action_dispatch;
mod presence_ws;
mod rooms_ws;
mod server_boot;
mod testing_reset_keeper_cache;
mod ws_upgrade_admission;
