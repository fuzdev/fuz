//! Shared `run_app` injection shapes for spine HTTP-server consumers.
//!
//! Every spine server drives the same `run_app(RunAppOptions)` lifecycle. The
//! test-binary swap points live here: [`ExtraActionSpecsFactory`], the shared
//! seam, folds extra `ActionSpec`s into the registry after the standard set,
//! and [`FinalActionSpecsFactory`] is the optional last-position seam a
//! consumer's testing binary uses to serve `_testing_action_manifest` over the
//! fully assembled list. This module owns their canonical forms, so each
//! consumer instantiates the app-generic one with a one-line concrete alias.
//!
//! The signal/drain half of the lifecycle lives in `fuz_http::lifecycle` —
//! it's transport-only and depends on no spine crate. These shapes can't join
//! it: the first takes the [`AppBackend`] and both return
//! [`crate::ActionSpec`], so they belong here, atop the spine graph.

use std::sync::Arc;

use crate::ActionSpec;
use crate::server::{AppBackend, StartupError};

/// Factory that constructs extra action specs to fold into the registry after
/// a consumer's standard specs, generic over the consumer's `App` type.
///
/// Production passes `None`. A test binary passes `Some(_)` to inject
/// `_testing_reset` (which captures `Arc<App>` for the consumer-side reset
/// closure), so the production crate stays clean of any `fuz_testing` dep —
/// the factory closes over `fuz_testing` types in the test binary's process
/// only, keeping the `cargo xtask check-release` dep-graph audit green.
///
/// The factory receives the server's own [`AppBackend`], whose keyring,
/// password hasher, daemon-token state, cookie name and write tracker
/// (`fuz_testing::testing_standard_specs` reads each) are the live server's
/// instances, as the TS twin's `create_testing_actions` takes the whole deps
/// bundle. An error refuses the boot, as a registry compile failure does.
pub type ExtraActionSpecsFactory<App> =
    Box<dyn FnOnce(Arc<App>, &AppBackend) -> Result<Vec<ActionSpec>, StartupError> + Send>;

/// Factory that builds action specs over the **assembled** spec list, run
/// after [`ExtraActionSpecsFactory`], whose output is mounted last.
///
/// The seam `_testing_action_manifest` needs: that spec reports the mounted
/// method set, so it must be built from every spec mounted before it, which
/// [`ExtraActionSpecsFactory`] can't see (it gets the app and the backend,
/// not the list). `testing_spine_stub` assembles its specs inline
/// and needs no hook; a consumer server assembles them behind its router
/// builder, so the last-position hook is the equivalent.
///
/// Production passes `None`; a test binary passes `Some(_)`, closing over
/// `fuz_testing` in its own process so the production graph stays clean
/// (`cargo xtask check-release`).
pub type FinalActionSpecsFactory = Box<dyn FnOnce(&[ActionSpec]) -> Vec<ActionSpec> + Send>;
