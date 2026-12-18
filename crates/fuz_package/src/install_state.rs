//! The install-state marker, `node_modules/.fuzi-state.json`: what the tree
//! was installed from, so a re-run against the same inputs can skip the
//! install.
//!
//! The marker is written into the staging tree before the swap, and recorded
//! in the staging completeness check, so it is published with the tree it
//! describes, by the same rename. fuzi does not fsync: after a host crash, the
//! marker can sit beside file contents that never reached the disk. It
//! records the BLAKE3 digest of the lockfile bytes the install planned from,
//! which lockfile format that was, the host in npm's `os` / `cpu` / `libc`
//! tokens, the omitted dependency classes (sorted, deduplicated), and fuzi's
//! version.
//!
//! An install is a no-op ([`node_modules_up_to_date`]) only when all of these
//! hold:
//!
//! - the marker reads and parses, and equals the one this install would
//!   write;
//! - no foreign installer's marker is there — the names the caller passes,
//!   each a file another installer writes into every tree it installs (npm's
//!   hidden lockfile `node_modules/.package-lock.json`), so its presence says
//!   that installer has worked on the tree since fuzi wrote it (fuzi never
//!   writes one);
//! - every top-level entry the plan places is there as the kind of entry fuzi
//!   places: a directory for a registry package, a symlink for a link.
//!
//! Every way the marker can fail to read — absent, a symlink, not a regular
//! file, over [`MAX_INSTALL_STATE_SIZE`], not UTF-8, not the schema — means
//! "not up to date", never an error: the install then runs and rewrites it.
//!
//! The check is cheap and structural, not a verify: it does not see an edit
//! inside a package or a removed nested package. `fuzi verify` checks the
//! structure in full, and `fuzi install --force` re-installs regardless.

use std::path::Path;

use fuz_crypto::ContentHash;
use serde::{Deserialize, Serialize};

use crate::Omit;
use crate::plan::InstallPlan;
use crate::platform::Platform;

/// The marker's file name, directly under `node_modules`. Dot-leading, so no
/// lockfile key can place a package at it (classify refuses a dot-leading key
/// component).
pub const INSTALL_STATE_FILE: &str = ".fuzi-state.json";

/// The read cap for the marker. A written marker is a few hundred bytes; a
/// larger file is not fuzi's.
pub const MAX_INSTALL_STATE_SIZE: u64 = 64 * 1024;

/// Which lockfile format drove the install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockSource {
    /// npm's `package-lock.json`.
    PackageLock,
}

/// The host an install selected platform packages for, in npm's tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRecord {
    /// npm `os` token (`linux`, `darwin`, …).
    pub os: String,
    /// npm `cpu` token (`x64`, `arm64`, …).
    pub cpu: String,
    /// npm `libc` token (`glibc` / `musl`), or `null` when the host imposes no
    /// libc filter (not Linux, or the probe was unclear).
    pub libc: Option<String>,
}

impl HostRecord {
    /// The record of `host`.
    #[must_use]
    pub fn of(host: &Platform) -> Self {
        Self {
            os: host.os.as_npm().to_string(),
            cpu: host.cpu.as_npm().to_string(),
            libc: host
                .libc
                .and_then(crate::platform::Libc::as_npm)
                .map(str::to_string),
        }
    }
}

/// The contents of `node_modules/.fuzi-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallState {
    /// BLAKE3 of the lockfile bytes the install planned from, lowercase hex.
    #[serde(with = "fuz_crypto::blake3_hex")]
    pub lock_blake3: ContentHash,
    /// Which lockfile format those bytes are.
    pub lock_source: LockSource,
    /// The host the platform packages were selected for.
    pub host: HostRecord,
    /// The omitted dependency classes, sorted and deduplicated.
    pub omit: Vec<Omit>,
    /// The version of fuzi that wrote the tree.
    pub fuzi_version: String,
}

impl InstallState {
    /// The marker an install from these inputs writes: `omit` is sorted and
    /// deduplicated, and the version is this build's.
    #[must_use]
    pub fn new(
        lock_blake3: ContentHash,
        lock_source: LockSource,
        host: &Platform,
        omit: &[Omit],
    ) -> Self {
        let mut omit = omit.to_vec();
        omit.sort_unstable();
        omit.dedup();
        Self {
            lock_blake3,
            lock_source,
            host: HostRecord::of(host),
            omit,
            fuzi_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// The marker file's bytes: pretty JSON and a trailing newline.
    ///
    /// # Errors
    ///
    /// A serde error if `lock_blake3` is not a BLAKE3 digest (the adapter
    /// refuses to write another algorithm under a BLAKE3 name).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        Ok(json)
    }
}

/// Read `<node_modules>/.fuzi-state.json`.
///
/// `None` if it does not read as a marker for any reason: absent, a symlink,
/// not a regular file (a FIFO is refused without blocking), over the cap, not
/// UTF-8, or not the schema.
#[must_use]
pub fn read_install_state(node_modules: &Path) -> Option<InstallState> {
    let bytes = fuz_sys::secure_file::load_bounded_file(
        &node_modules.join(INSTALL_STATE_FILE),
        MAX_INSTALL_STATE_SIZE,
    )
    .ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    serde_json::from_str(text).ok()
}

/// Whether `<project_dir>/node_modules` is already what an install of `plan`
/// with marker `expected` would publish, by the rules in the module docs.
///
/// `foreign_markers` names the files, directly under `node_modules`, whose
/// presence says another installer has worked on the tree (npm's
/// `.package-lock.json`).
///
/// One `lstat` per top-level entry the plan places: a registry package at
/// depth 1 (`node_modules/<name>` or `node_modules/@scope/<name>`) must be a
/// directory, a link a symlink. Nested placements are not looked at.
#[must_use]
pub fn node_modules_up_to_date(
    project_dir: &Path,
    expected: &InstallState,
    plan: &InstallPlan,
    foreign_markers: &[&str],
) -> bool {
    let nm = project_dir.join("node_modules");
    if read_install_state(&nm).as_ref() != Some(expected) {
        return false;
    }
    // Only a clean absence counts: an `lstat` that fails some other way
    // (permissions) cannot say the other installer has not been here.
    let foreign_absent = foreign_markers.iter().all(|marker| {
        std::fs::symlink_metadata(nm.join(marker))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    });
    if !foreign_absent {
        return false;
    }
    let present = |key: &crate::entry::InstallPath, is_kind: fn(&std::fs::FileType) -> bool| {
        key.nm_relative().is_some_and(|rel| {
            std::fs::symlink_metadata(nm.join(rel)).is_ok_and(|meta| is_kind(&meta.file_type()))
        })
    };
    plan.placements
        .iter()
        .filter(|p| p.path.depth() == 1)
        .all(|p| present(&p.path, std::fs::FileType::is_dir))
        && plan
            .links
            .iter()
            .filter(|l| l.path.depth() == 1)
            .all(|l| present(&l.path, std::fs::FileType::is_symlink))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::host_linux_x64_glibc;

    fn state() -> InstallState {
        InstallState::new(
            ContentHash::blake3(b"lock"),
            LockSource::PackageLock,
            &host_linux_x64_glibc(),
            &[Omit::Peer, Omit::Dev, Omit::Peer],
        )
    }

    #[test]
    fn the_marker_is_the_documented_schema() {
        let json = state().to_json().unwrap();
        assert!(json.ends_with("}\n"), "{json:?}");
        assert_eq!(
            MAX_INSTALL_STATE_SIZE,
            64 * 1024,
            "docs/fuzi.md states the cap"
        );
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "lock_blake3": ContentHash::blake3(b"lock").to_hex(),
                "lock_source": "package_lock",
                "host": {"os": "linux", "cpu": "x64", "libc": "glibc"},
                "omit": ["dev", "peer"],
                "fuzi_version": env!("CARGO_PKG_VERSION"),
            })
        );
    }

    /// No libc filter is recorded as an explicit `null`.
    #[test]
    fn an_unfiltered_libc_is_null() {
        let mut host = host_linux_x64_glibc();
        host.libc = None;
        let state = InstallState::new(
            ContentHash::blake3(b"lock"),
            LockSource::PackageLock,
            &host,
            &[],
        );
        let value: serde_json::Value = serde_json::from_str(&state.to_json().unwrap()).unwrap();
        assert_eq!(value["host"]["libc"], serde_json::Value::Null);
        assert_eq!(value["omit"], serde_json::json!([]));
    }

    #[test]
    fn a_written_marker_reads_back() {
        let nm = tempfile::tempdir().unwrap();
        std::fs::write(
            nm.path().join(INSTALL_STATE_FILE),
            state().to_json().unwrap(),
        )
        .unwrap();
        assert_eq!(read_install_state(nm.path()), Some(state()));
    }

    /// Every way the file can fail to be a marker reads as no marker.
    #[test]
    fn an_unreadable_marker_is_none() {
        let good = state().to_json().unwrap();
        let mut unknown: serde_json::Value = serde_json::from_str(&good).unwrap();
        unknown["extra"] = serde_json::json!(1);
        let mut wrong_hash: serde_json::Value = serde_json::from_str(&good).unwrap();
        wrong_hash["lock_blake3"] = serde_json::json!("not hex");
        let oversized = format!(
            "{good}{}",
            " ".repeat(usize::try_from(MAX_INSTALL_STATE_SIZE).unwrap())
        );
        let cases: [(&str, Vec<u8>); 5] = [
            ("garbled", b"{not json".to_vec()),
            ("unknown field", unknown.to_string().into_bytes()),
            ("bad digest", wrong_hash.to_string().into_bytes()),
            ("oversized", oversized.into_bytes()),
            ("not utf-8", b"{\"lock_blake3\": \"\xff\"}".to_vec()),
        ];
        for (label, bytes) in cases {
            let nm = tempfile::tempdir().unwrap();
            std::fs::write(nm.path().join(INSTALL_STATE_FILE), bytes).unwrap();
            assert_eq!(read_install_state(nm.path()), None, "{label}");
        }

        // A symlink to a valid marker is not followed.
        let nm = tempfile::tempdir().unwrap();
        std::fs::write(nm.path().join("real.json"), &good).unwrap();
        std::os::unix::fs::symlink("real.json", nm.path().join(INSTALL_STATE_FILE)).unwrap();
        assert_eq!(read_install_state(nm.path()), None, "symlink");

        // A FIFO is refused without blocking on a writer.
        let nm = tempfile::tempdir().unwrap();
        nix::unistd::mkfifo(
            &nm.path().join(INSTALL_STATE_FILE),
            nix::sys::stat::Mode::S_IRWXU,
        )
        .unwrap();
        assert_eq!(read_install_state(nm.path()), None, "fifo");

        // A directory, and nothing at all.
        let nm = tempfile::tempdir().unwrap();
        std::fs::create_dir(nm.path().join(INSTALL_STATE_FILE)).unwrap();
        assert_eq!(read_install_state(nm.path()), None, "directory");
        let nm = tempfile::tempdir().unwrap();
        assert_eq!(read_install_state(nm.path()), None, "absent");
    }
}
