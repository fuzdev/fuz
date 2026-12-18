//! `cargo xtask check-release` — production builds must not pull in
//! `fuz_testing`, `fuz_audit`, or `fuz_sign`, nor a `test_*` feature seam.
//!
//! Thin wrapper around [`fuz_audit::run_check_release_cli_with_rules`]. The
//! audit logic itself lives in the `fuz_audit` crate so consumer-workspace
//! xtasks (`zap`, `zzz`, and any future Rust workspace consuming the
//! spine) can adopt the same check via a single function call.
//!
//! This workspace additionally forbids `fuz_sign` (the producer-side signing
//! crate) globally: the `fuz` consumer binary must only verify, never sign, so
//! its dependency graph must exclude signing, and no other local package may
//! declare it outside `[dev-dependencies]`. `xtask` itself signs and depends
//! on `fuz_sign`, but is `dev_only`-exempt from the scan.
//!
//! It also applies *per-binary* rules: the sealed `fuz`/`fuzd` binaries must
//! not depend on the npm-bridge installer's crates (`fuzi`, `fuz_package`,
//! `fuz_npm` — the installer is out of core), while the `fuzi` binary itself
//! legitimately depends on `fuz_package` and `fuz_npm`. A global forbid can't
//! express that — it would flag `fuzi` — so the rule is scoped to `fuz` and
//! `fuzd` only. The planned `fuzp` binary (a CLI over the engine and the fuz
//! registry) must not reach the npm bridge, `fuz_npm`; until that binary
//! exists the rule walks nothing, and the run says so.

use std::process::ExitCode;

/// Run the workspace dep-graph audit. Wraps
/// [`fuz_audit::run_check_release_cli_with_rules`], forbidding `fuz_sign`
/// globally, the installer's crates for the `fuz`/`fuzd` binaries, and
/// `fuz_npm` for `fuzp`.
pub fn check_release() -> ExitCode {
    use fuz_audit::{AuditRules, PerBinaryForbid};
    fuz_audit::run_check_release_cli_with_rules(&AuditRules {
        extra_forbidden: &["fuz_sign"],
        per_binary: &[
            PerBinaryForbid {
                binary: "fuz",
                crates: &["fuzi", "fuz_package", "fuz_npm"],
            },
            PerBinaryForbid {
                binary: "fuzd",
                crates: &["fuzi", "fuz_package", "fuz_npm"],
            },
            PerBinaryForbid {
                binary: "fuzp",
                crates: &["fuz_npm"],
            },
        ],
    })
}
