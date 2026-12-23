//! What a suite needs to publish, fetch and install in a temp home: the home,
//! a trust anchor holding one key, and a self artifact to publish.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use fuz_artifact::{ArtifactMeta, ArtifactOutputs};
use fuz_crypto::ContentHash;
use fuz_sign::SigningKey;
use fuz_sys::SECURE_DIR_MODE;

/// Serializes the binary's tests. The trust anchor and home override are
/// process globals, and cargo runs a binary's `#[test]`s on parallel threads. A
/// tokio mutex (not std) so it can be held across `.await` without tripping
/// `await_holding_lock` and without poisoning when an assertion panics.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A fresh temp home, pinned to `0700` and installed as the process-wide
/// `~/.fuz` override for the test body (called under [`SERIAL`]). The returned
/// `TempDir` must outlive it.
///
/// The mode is **set**, not inherited. `tempfile::tempdir()` creates at the std
/// default `0o777` masked by the process umask, so under a permissive runner
/// umask (`umask 000`, routine in containers) the home would arrive
/// world-writable, and every fetch and install would refuse with
/// `InsecureHome` before reaching the trust path. [`SECURE_DIR_MODE`] is what a
/// real `ensure_fuz_home` creates; a test that wants a world-writable home
/// chmods after this call.
pub fn fresh_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        home.path(),
        std::fs::Permissions::from_mode(SECURE_DIR_MODE),
    )
    .unwrap();
    fuz_home::set_fuz_home_override_for_testing(home.path());
    home
}

/// Reset the trust anchor to exactly `key` (called under [`SERIAL`]).
///
/// It drops the keys [`super::trust`] registers once per process, so a binary
/// uses one or the other.
pub fn trust_only(key: &SigningKey) {
    fuz_crypto::clear_trusted_keys_for_testing();
    fuz_crypto::add_trusted_key_for_testing(&key.verifying_key());
}

/// Build a fuz-only self artifact on disk (binary + matching meta.json) for the
/// publish flows.
pub fn make_self_artifact(dir: &Path, version: &str, content: &[u8]) -> ArtifactMeta {
    std::fs::write(dir.join("fuz"), content).unwrap();
    let outputs = ArtifactOutputs {
        fuz: ContentHash::blake3(content),
    };
    let meta = ArtifactMeta::new_remote(outputs.content_hash(), version.to_string(), outputs);
    meta.write(dir).unwrap();
    meta
}
