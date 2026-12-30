//! `fuz_auth`'s integration tests, one binary: each file beside this one is a
//! module of it, declared here (`cargo xtask check-release` refuses one that
//! isn't). A binary a file would link the spine and pglet once each. One
//! file's tests run by its module:
//! `cargo test -p fuz_auth --test suite account_delete::`.

mod account_delete;
mod account_delete_races;
mod account_key_share;
mod account_lock_parties;
mod account_lockout_clear;
mod acting_role;
mod actor_search;
mod admin_audit_actor;
mod admin_finds;
mod admin_removal_races;
mod api_token;
mod api_token_capped;
mod audit_drain;
mod auth_cleanup;
mod authorization_phase;
mod bootstrap;
mod columns;
mod common;
mod credential_deadline;
mod credential_mint_race;
mod invite_admin;
mod login;
mod migrations;
mod public_request_context;
mod resolve_auth;
mod rest_internal_errors;
mod revalidate_auth;
mod revocation_guard;
mod role_grant_assign_races;
mod role_grant_offer;
mod role_grant_queries;
mod scope_rules;
mod scope_teardown_races;
mod self_service_role;
mod self_service_role_races;
mod session_find;
mod session_lifetime;
mod signup;
mod supersede_notifications;
mod token_scope_surface_census;
