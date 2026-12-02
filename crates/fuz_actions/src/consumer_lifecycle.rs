//! Shared `run_app` injection shapes for spine HTTP-server consumers.
//!
//! Every spine server drives the same `run_app(RunAppOptions)` lifecycle. The
//! test-binary swap points live here: [`ExtraActionSpecsFactory`], the shared
//! seam, folds extra `ActionSpec`s into the registry after the standard set,
//! and [`FinalActionSpecsFactory`] is the optional last-position seam a
//! consumer's testing binary uses to serve `_testing_action_manifest` over the
//! fully assembled list. This module owns their canonical forms, with the
//! runtime the first receives, so each consumer instantiates the app-generic
//! one with a one-line concrete alias.
//!
//! The signal/drain half of the lifecycle lives in `fuz_http::lifecycle` —
//! it's transport-only and depends on no spine crate. These shapes can't join
//! it: [`ExtraActionSpecsRuntime`] carries `fuz_auth` types and the factory
//! returns [`crate::ActionSpec`], so they belong here, atop the spine graph.

use std::sync::Arc;

use crate::ActionSpec;
use crate::server::StartupError;

/// Runtime state surfaced to an [`ExtraActionSpecsFactory`].
///
/// The keyring, password hasher, and daemon-token state a test binary's
/// `_testing_reset` action needs to seed a fresh keeper inline, and the audit
/// emitter its `_testing_drain_effects` awaits.
///
/// A consumer builds these refs during its normal assembly and threads them
/// in so `fuz_testing` doesn't have to re-derive the production shapes.
/// Production passes no factory and never constructs this struct.
#[expect(
    missing_debug_implementations,
    reason = "Arc-of-dyn fields don't auto-derive `Debug`"
)]
pub struct ExtraActionSpecsRuntime {
    /// Argon2 hasher — the same instance the live server signs + verifies
    /// with. A test binary swaps in `fuz_testing::TestingArgon2idHasher` for
    /// ~1-5 ms argon2; production wires `fuz_auth::Argon2idHasher`.
    pub password_hasher: Arc<dyn fuz_auth::PasswordHasher>,
    /// Cookie-signing keyring — the same instance the live server uses.
    pub keyring: Arc<fuz_auth::Keyring>,
    /// Daemon-token runtime state — `Some(_)` when a daemon token is
    /// mounted. `_testing_reset` refreshes `keeper_account_id` here once its
    /// re-seed commits.
    pub daemon_token_state: Option<fuz_auth::SharedDaemonTokenState>,
    /// Per-app session cookie name (default
    /// [`fuz_auth::SESSION_COOKIE_NAME`]) — `_testing_reset` signs the seeded
    /// keeper's cookie under this so the harness jars it under the same name
    /// the live server reads.
    pub session_cookie_name: &'static str,
    /// The audit emitter — the live server's instance.
    pub audit_emitter: Arc<fuz_auth::AuditEmitter>,
    /// The server's tracker of detached writes (the audit emitter's pool
    /// writes, the gate's token touches), which `_testing_drain_effects`
    /// awaits.
    pub background_writes: Arc<fuz_http::BackgroundWrites>,
}

/// Factory that constructs extra action specs to fold into the registry after
/// a consumer's standard specs, generic over the consumer's `App` type.
///
/// Production passes `None`. A test binary passes `Some(_)` to inject
/// `_testing_reset` (which captures `Arc<App>` for the consumer-side reset
/// closure), so the production crate stays clean of any `fuz_testing` dep —
/// the factory closes over `fuz_testing` types in the test binary's process
/// only, keeping the `cargo xtask check-release` dep-graph audit green.
///
/// The factory receives an [`ExtraActionSpecsRuntime`] so it can wire the
/// action-handler's required state (keyring, password hasher, daemon-token
/// state, audit emitter) without re-deriving the production shapes. An error
/// refuses the boot, as a registry compile failure does.
pub type ExtraActionSpecsFactory<App> = Box<
    dyn FnOnce(Arc<App>, ExtraActionSpecsRuntime) -> Result<Vec<ActionSpec>, StartupError> + Send,
>;

/// Factory that builds action specs over the **assembled** spec list, run
/// after [`ExtraActionSpecsFactory`], whose output is mounted last.
///
/// The seam `_testing_action_manifest` needs: that spec reports the mounted
/// method set, so it must be built from every spec mounted before it, which
/// [`ExtraActionSpecsFactory`] can't see (it gets the app and the spine's
/// runtime, not the list). `testing_spine_stub` assembles its specs inline
/// and needs no hook; a consumer server assembles them behind its router
/// builder, so the last-position hook is the equivalent.
///
/// Production passes `None`; a test binary passes `Some(_)`, closing over
/// `fuz_testing` in its own process so the production graph stays clean
/// (`cargo xtask check-release`).
pub type FinalActionSpecsFactory = Box<dyn FnOnce(&[ActionSpec]) -> Vec<ActionSpec> + Send>;
