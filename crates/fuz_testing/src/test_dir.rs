//! A directory of a test's own, removed on drop: [`TestDir`].

#![expect(
    clippy::expect_used,
    reason = "a test harness: a setup fault panics loudly naming the step, and the in-tests carve-out doesn't reach a library module"
)]

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use fuz_sys::fs::CleanupGuard;
use fuz_sys::rand::random_hex_suffix;

/// A fresh directory under the system temp directory, removed with everything
/// in it when the value drops, a failing test's unwind included.
///
/// Its mode is `0700` whatever the umask. Drop it after whatever writes there:
/// fields drop in declaration order and locals in reverse, so declare it after
/// the router or store as a field, and before it as a local.
#[derive(Debug)]
pub struct TestDir {
    path: PathBuf,
    _guard: CleanupGuard,
}

impl TestDir {
    /// Create `<prefix>_<random>` under the system temp directory.
    ///
    /// # Panics
    ///
    /// When it can't be created.
    #[must_use]
    pub fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}_{}", random_hex_suffix()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create the test's directory");
        Self {
            _guard: CleanupGuard::new(path.clone()),
            path,
        }
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::TestDir;

    #[test]
    fn a_test_dir_is_private_its_own_and_removed_on_drop() {
        let a = TestDir::new("fuz_testing_test_dir");
        let b = TestDir::new("fuz_testing_test_dir");
        assert_ne!(a.path(), b.path());
        let mode = std::fs::metadata(a.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::create_dir(a.path().join("nested")).unwrap();
        std::fs::write(a.path().join("nested/file"), "bytes").unwrap();
        let path = a.path().to_path_buf();
        drop(a);
        assert!(!path.exists());
        assert!(b.path().is_dir());
    }
}
