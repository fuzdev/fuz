//! Shared test helpers — SRI builders, a fixed test host, gzipped-tar
//! builders, a link workspace, plan/state fixtures, the resolver's toy
//! version scheme and registry, and placement's unplaceable shapes.
//!
//! Consolidated here so each module's `mod tests` reaches for the same
//! primitives instead of re-deriving them; compiled for this crate's own tests
//! and, under the `test_fixtures` feature, for a dependent crate's (`fuz_npm`'s
//! dev-dependency edge).
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::missing_const_for_fn,
    clippy::too_long_first_doc_paragraph,
    reason = "test fixtures: a fixture that fails to build is a failed test"
)]

mod place;
mod place_search;
mod resolve;

use std::io::Write as _;

use fuz_crypto::ContentHash;

use crate::platform::{Cpu, Libc, Os, Platform};

pub use place::{Unplaceable, confirm_placement_refusals, place_checked, unplaceable};
pub use place_search::{Search, SearchRoot, rule_root_slots, search_tree};
pub use resolve::{
    FixtureError, FixtureRegistry, SourceCalls, ToyLine, ToyPattern, ToyRange, ToyRelease,
    ToyScheme, ToyVersion, toy_bad_name, toy_dep, toy_dep_spec, toy_invalid, tr, tv,
};

/// The `sha512-<base64>` SRI string of `data` — the form an npm `integrity`
/// field carries.
pub fn sha512_sri(data: &[u8]) -> String {
    ContentHash::sha512(data).to_sri()
}

/// The `sha256-<base64>` SRI string of `data` (for the weaker-hash test paths).
pub fn sha256_sri(data: &[u8]) -> String {
    ContentHash::sha256(data).to_sri()
}

/// The sha512 [`ContentHash`] of `data` — the plan and cache key a lock's
/// sha512 integrity names.
pub fn integrity_of(data: &[u8]) -> ContentHash {
    ContentHash::sha512(data)
}

/// The canonical test host: linux / x64 / glibc.
pub fn host_linux_x64_glibc() -> Platform {
    Platform {
        os: Os::Linux,
        cpu: Cpu::X64,
        libc: Some(Libc::Glibc),
    }
}

/// One regular-file tar entry — the common case for [`gz_tar`].
pub fn reg<'a>(
    name: &'a str,
    mode: u32,
    data: &'a [u8],
) -> (&'a str, u32, tar::EntryType, &'a [u8]) {
    (name, mode, tar::EntryType::Regular, data)
}

/// Build a gzipped tar from `(path, mode, type, data)` entries. Pair with
/// [`reg`] for the regular-file case: `gz_tar(&[reg("package/x", 0o644, b"…")])`.
pub fn gz_tar(entries: &[(&str, u32, tar::EntryType, &[u8])]) -> Vec<u8> {
    let mut tar_data = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_data);
        for (name, mode, ty, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_path(name).expect("set path");
            header.set_entry_type(*ty);
            header.set_size(data.len() as u64);
            header.set_mode(*mode);
            header.set_cksum();
            builder.append(&header, &data[..]).expect("append");
        }
        builder.finish().expect("finish tar");
    }
    gz(&tar_data)
}

/// A mode-`0644` tar header carrying `name` verbatim — for adversarial names
/// (`..`, absolute) the `tar` builder's `set_path` refuses to write but a
/// reader must still defend against. `name` must fit the 100-byte field.
pub fn raw_header(name: &[u8], ty: tar::EntryType, size: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.as_old_mut().name[..name.len()].copy_from_slice(name);
    header.set_entry_type(ty);
    header.set_mode(0o644);
    header.set_size(size);
    header.set_cksum();
    header
}

/// Build a gzipped tar from prebuilt `(header, body)` pairs (see
/// [`raw_header`]), end-of-archive marker included.
pub fn gz_raw_tar(entries: &[(tar::Header, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (header, body) in entries {
        builder.append(header, *body).expect("append");
    }
    gz(&builder.into_inner().expect("finish tar"))
}

/// gzip `data` as one member.
pub fn gz(data: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("gz write");
    enc.finish().expect("gz finish")
}

/// A no-follow listing of everything under `dir`: one `path kind mode size`
/// line per entry (a symlink also carries its text), sorted. Comparing two
/// listings is how a test proves a link target was left alone — a created,
/// removed, retyped, chmodded, or resized entry changes it.
pub fn tree_listing(dir: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt as _;

    fn walk(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("dir entry").path();
            let meta = std::fs::symlink_metadata(&path).expect("lstat");
            let rel = path.strip_prefix(root).expect("under root").display();
            let mode = meta.permissions().mode() & 0o7777;
            if meta.file_type().is_symlink() {
                let text = std::fs::read_link(&path).expect("readlink");
                out.push(format!("{rel} link -> {}", text.display()));
            } else if meta.is_dir() {
                out.push(format!("{rel} dir {mode:o}"));
                walk(root, &path, out);
            } else {
                out.push(format!("{rel} file {mode:o} {}", meta.len()));
            }
        }
    }

    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// A workspace `<w>/app` beside `<w>/lib`: the target carries a manifest, a
/// sentinel, an executable bin, and a non-executable one. Returns
/// (workspace, app, lib).
pub fn link_workspace() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    let w = tempfile::TempDir::new().expect("tempdir");
    let app = w.path().join("app");
    let lib = w.path().join("lib");
    fs::create_dir(&app).expect("mkdir app");
    fs::create_dir_all(lib.join("bin")).expect("mkdir lib/bin");
    fs::write(lib.join("package.json"), br#"{"name":"lib"}"#).expect("write manifest");
    fs::write(lib.join("sentinel"), b"keep").expect("write sentinel");
    fs::write(lib.join("bin/run.js"), b"#!/usr/bin/env node\n").expect("write run.js");
    fs::set_permissions(lib.join("bin/run.js"), fs::Permissions::from_mode(0o755))
        .expect("chmod run.js");
    fs::write(lib.join("bin/plain.js"), b"#!/usr/bin/env node\n").expect("write plain.js");
    fs::set_permissions(lib.join("bin/plain.js"), fs::Permissions::from_mode(0o644))
        .expect("chmod plain.js");
    (w, app, lib)
}

/// A plan placing one tarball at `path` with the bytes' integrity + URL.
pub fn plan_for(path: &str, url: &str, integrity: ContentHash) -> crate::plan::InstallPlan {
    let mut plan = crate::plan::InstallPlan::default();
    plan.fetch_set.insert(
        integrity.clone(),
        crate::plan::FetchInfo {
            resolved: url.to_string(),
        },
    );
    plan.placements.push(crate::plan::PackagePlacement {
        path: crate::entry::InstallPath::new(path),
        version: None,
        integrity,
        bins: std::collections::BTreeMap::new(),
    });
    plan
}

/// An install-state marker for tests that materialize without going through
/// `install`: the digest of `b"lock"`, a linux-x64-glibc host, nothing
/// omitted.
pub fn test_state() -> crate::install_state::InstallState {
    crate::install_state::InstallState::new(
        ContentHash::blake3(b"lock"),
        crate::install_state::LockSource::PackageLock,
        &host_linux_x64_glibc(),
        &[],
    )
}
