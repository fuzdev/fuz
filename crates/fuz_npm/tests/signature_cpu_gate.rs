//! The CPU gate in front of graviola's signature check.
//!
//! graviola asserts its CPU floor on every entry point, and under the release
//! profile's `panic = "abort"` that would end the process mid-resolve; the
//! check must refuse first with `unsupported_cpu`. Driven through graviola's
//! debug-build hook: with `debug_assertions` its CPU probe honors
//! `GRAVIOLA_CPU_DISABLE_<feature>` (printing a `DEBUG:` line), and `aes` is
//! required on both `x86_64` and `aarch64`. The hook is read from the
//! environment, which a test can't set in its own process
//! (`unsafe_code = "forbid"`), so the parent re-runs this test binary with it
//! set, filtered to the child test. Without `debug_assertions` both are
//! compiled out.

#![cfg(debug_assertions)]

use fuz_npm::{NPM_REGISTRY_KEYS, RegistrySignature, verify_registry_signatures};

/// Set in the child's environment; the child test does its work only there.
const CHILD_MARKER: &str = "FUZ_NPM_CPU_GATE_CHILD";

/// Printed by the child once its assertions hold.
const CHILD_PASSED: &str = "cpu-gate-child: refused as unsupported_cpu";

#[test]
#[expect(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the exec-free disallow guards fuz_npm's own source; this harness re-runs its own test binary from outside"
)]
fn a_signature_check_on_an_unsupported_cpu_refuses_without_aborting() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "the_child_with_aes_disabled",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_MARKER, "1")
        .env("GRAVIOLA_CPU_DISABLE_aes", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "child failed ({:?}):\n{stdout}\n{stderr}",
        output.status
    );
    assert!(stdout.contains(CHILD_PASSED), "{stdout}\n{stderr}");
}

/// The child: a signature by a known key on a CPU graviola refuses. A no-op
/// outside the parent's re-run.
#[test]
fn the_child_with_aes_disabled() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    let signature = RegistrySignature {
        keyid: NPM_REGISTRY_KEYS[1].keyid.to_string(),
        sig: "MEUCIQ==".to_string(),
    };
    let err = verify_registry_signatures("a", "1.0.0", "sha512-x", &[signature], None).unwrap_err();
    assert_eq!(err.kind(), "unsupported_cpu", "{err}");
    assert_eq!(err.exit_code(), 78);
    // No signature means no graviola call, and no CPU question.
    let err = verify_registry_signatures("a", "1.0.0", "sha512-x", &[], None).unwrap_err();
    assert_eq!(err.kind(), "registry_signature_missing");
    println!("{CHILD_PASSED}");
}
