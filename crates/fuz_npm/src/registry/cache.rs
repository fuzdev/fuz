//! The registry metadata cache: one file per (registry host, package,
//! document) under `~/.fuz/cache/npm-meta/`.
//!
//! ```text
//! ~/.fuz/cache/npm-meta/                       0700
//! └── registry.npmjs.org/                      0700, one per registry host
//!     ├── svelte.abbrev.json                   0600
//!     ├── svelte.full.json
//!     ├── @sveltejs%2fkit.abbrev.json
//!     ├── !j!s!o!n!stream.abbrev.json          JSONStream (`name.rs`'s encoding)
//!     └── fsevents@2.3.3.version.json          one version's own document
//! ```
//!
//! A per-version document's stem is the name's, `@`, and the version under
//! the same case escape (`1.0.0-!r!c.1`); `@` never appears in a name's
//! stem past its first byte, and the `.version.json` suffix tells the kinds
//! apart. A stem whose file name would pass the component limit is stored
//! as `#` and the blake3 hex of `name@version` instead. A per-version
//! document is immutable once published, so its entry is never revalidated:
//! the registry sends it without an `ETag`, and a cached one is used as is.
//!
//! An entry is one JSON header line, a newline, and the document body exactly
//! as the registry served it (after the transfer's gzip is decoded):
//!
//! ```text
//! {"etag":"\"f7cf60978cb2416e5cccc3ec211827c0\"","fetched_at":"2026-12-18T10:00:00Z","url":"https://registry.npmjs.org/svelte","doctype":"abbrev","body_len":1811038,"body_blake3":"<64 hex>"}
//! {"name":"svelte","dist-tags":{…},"versions":{…},"modified":"…"}
//! ```
//!
//! - **Header first** online: [`MetadataCache::lookup_header`] reads only
//!   the header line, for the `ETag` a conditional request sends; the body
//!   is read, checked, and parsed only when the registry answers `304`
//!   (or offline), so a `200` never parses a body it replaces.
//! - **Read** no-follow and bounded (the document's cap plus
//!   [`MAX_HEADER_LEN`] and the newline), each part held to its own cap. An
//!   entry is *corrupt* when a part is over its cap, its header doesn't
//!   parse or names another URL or document, its body's length or blake3
//!   differs from the header's, or the body isn't a valid packument for the
//!   name.
//!   Online, a corrupt entry is refetched unconditionally and replaced;
//!   offline it is a miss (`offline_metadata_miss`, cause `corrupt`).
//! - **Written** whole with `fuz_sys::fs::write_atomic` (temp, fsync, rename,
//!   fsync of the directory), at `0600` in a `0700` directory. The header's
//!   blake3 is the torn-write check, so the directory fsync is more than this
//!   regenerable cache needs; it is kept because `write_atomic` is the one
//!   writer.
//! - **No lock and no eviction.** Two runs writing one entry each rename a
//!   whole file over it; the last wins, and both were valid. A crash between
//!   `write_atomic`'s temp and its rename leaves a `.<file>.tmp.<pid>`, swept
//!   once it is an hour old (a younger one may be a live run's).
//!
//! One directory per registry *host*, so a second registry on the same host
//! under another path would share it; fuzi talks to one registry
//! (`Registry::npmjs`), and the header's `url` check keeps a mixup a miss.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use fuz_package::PackageError;
use fuz_sys::secure_file::SecureFileError;

use super::endpoint::Registry;
use super::name::PackageName;
use super::packument::{Doctype, MAX_VERSION_DOCUMENT_SIZE, Packument, VersionDocument};
use crate::FuziError;
use crate::semver::NpmVersion;

/// The header line's cap. An `ETag` and a URL fit in far less.
pub const MAX_HEADER_LEN: u64 = 64 * 1024;

/// How old a stranded `write_atomic` temp must be before the sweep removes it.
const TEMP_STALE_AGE: Duration = Duration::from_hours(1);

/// The registry metadata cache rooted at a directory (normally
/// `~/.fuz/cache/npm-meta/`).
#[derive(Debug, Clone)]
pub struct MetadataCache {
    root: PathBuf,
}

/// Which document an entry holds: a package's two, or one version's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum EntryKind {
    /// [`Doctype::Abbreviated`].
    #[serde(rename = "abbrev")]
    Abbreviated,
    /// [`Doctype::Full`].
    #[serde(rename = "full")]
    Full,
    /// A per-version document ([`VersionDocument`]).
    #[serde(rename = "version")]
    Version,
}

impl EntryKind {
    const fn of(doctype: Doctype) -> Self {
        match doctype {
            Doctype::Abbreviated => Self::Abbreviated,
            Doctype::Full => Self::Full,
        }
    }

    const fn max_size(self) -> u64 {
        match self {
            Self::Abbreviated => Doctype::Abbreviated.max_size(),
            Self::Full => Doctype::Full.max_size(),
            Self::Version => MAX_VERSION_DOCUMENT_SIZE,
        }
    }
}

/// An entry's header line. Our own format, so unknown fields are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryHeader {
    /// The response's `ETag`, sent back as `If-None-Match`.
    etag: Option<String>,
    /// When the body was fetched (RFC 3339, UTC, seconds).
    fetched_at: String,
    /// The URL the body came from.
    url: String,
    /// Which document the body is.
    doctype: EntryKind,
    /// The body's length in bytes.
    body_len: u64,
    /// The body's blake3, lowercase hex.
    body_blake3: String,
}

/// A usable cache entry.
#[derive(Debug, Clone)]
pub struct CachedPackument {
    /// The `ETag` the body was served with, if any.
    pub etag: Option<String>,
    /// The parsed, checked document.
    pub packument: Packument,
}

/// An entry's `ETag` and its body, read and checked but not parsed.
type RawEntry = (Option<String>, Vec<u8>);

/// What a cache lookup found: a packument's entry ([`CachedPackument`]) or a
/// per-version document's.
#[derive(Debug)]
pub enum CacheLookup<T = CachedPackument> {
    /// A valid entry.
    Hit(T),
    /// No entry.
    Absent,
    /// An entry that failed a check; `why` says which.
    Corrupt {
        /// The entry's path.
        path: PathBuf,
        /// The check it failed.
        why: String,
    },
}

impl MetadataCache {
    /// A cache rooted at `root`. Touches nothing on disk.
    #[must_use]
    pub const fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// The cache at `~/.fuz/cache/npm-meta/`. Touches nothing on disk.
    ///
    /// # Errors
    ///
    /// [`PackageError::Io`] when the fuz home can't be resolved.
    pub fn open_default() -> Result<Self, FuziError> {
        fuz_home::get_npm_meta_cache_dir()
            .map(Self::at)
            .map_err(|e| {
                PackageError::Io {
                    what: "resolve npm metadata cache dir",
                    source: std::io::Error::other(e),
                }
                .into()
            })
    }

    /// The directory holding `registry`'s entries.
    #[must_use]
    pub fn host_dir(&self, registry: &Registry) -> PathBuf {
        self.root.join(registry.cache_dir_name())
    }

    /// The entry path for `name`'s `doctype` document from `registry`.
    #[must_use]
    pub fn entry_path(&self, registry: &Registry, name: &PackageName, doctype: Doctype) -> PathBuf {
        self.host_dir(registry)
            .join(format!("{}.{}.json", name.cache_stem(), doctype.file_tag()))
    }

    /// The entry path for `name@version`'s own document (the module doc's
    /// encoding). A parsed version holds only digits, letters, `.`, `-`,
    /// and `+`, so no version reaches outside the host directory.
    #[must_use]
    pub fn version_entry_path(
        &self,
        registry: &Registry,
        name: &PackageName,
        version: &NpmVersion,
    ) -> PathBuf {
        let version = version.to_string();
        let mut stem = name.cache_stem();
        stem.push('@');
        for c in version.chars() {
            if c.is_ascii_uppercase() {
                stem.push('!');
                stem.push(c.to_ascii_lowercase());
            } else {
                stem.push(c);
            }
        }
        if stem.len() > super::name::MAX_CACHE_STEM {
            stem = format!(
                "#{}",
                blake3::hash(format!("{name}@{version}").as_bytes()).to_hex()
            );
        }
        self.host_dir(registry).join(format!("{stem}.version.json"))
    }

    /// Read only the header line of `name`'s `doctype` entry: its `ETag`,
    /// for a conditional request, without reading or checking the body.
    /// [`CacheLookup::Hit`] says only that the header is ours for this
    /// document; the body is checked when [`MetadataCache::lookup`] reads it.
    ///
    /// # Errors
    ///
    /// As [`MetadataCache::lookup`].
    pub fn lookup_header(
        &self,
        registry: &Registry,
        name: &PackageName,
        doctype: Doctype,
    ) -> Result<CacheLookup<Option<String>>, FuziError> {
        use std::io::{BufRead as _, Read as _};
        let path = self.entry_path(registry, name, doctype);
        let corrupt = |why: String| {
            Ok(CacheLookup::Corrupt {
                path: path.clone(),
                why,
            })
        };
        let file = match fuz_sys::secure_file::open_nofollow_regular(&path) {
            Ok((file, _)) => file,
            Err(SecureFileError::NotFound(_)) => return Ok(CacheLookup::Absent),
            Err(e @ (SecureFileError::Symlink(_) | SecureFileError::NotRegularFile(_))) => {
                return corrupt(e.to_string());
            }
            Err(e) => return Err(cache_read_failure(e)),
        };
        let mut line = Vec::new();
        std::io::BufReader::new(file)
            .take(MAX_HEADER_LEN + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| cache_read_failure(SecureFileError::Io(path.clone(), e)))?;
        if line.last() != Some(&b'\n') {
            return corrupt(if line.len() as u64 > MAX_HEADER_LEN {
                "header line over its cap".into()
            } else {
                "no header line".into()
            });
        }
        line.pop();
        let header =
            match check_header(&line, &registry.packument_url(name), EntryKind::of(doctype)) {
                Ok(header) => header,
                Err(why) => return corrupt(why),
            };
        Ok(CacheLookup::Hit(header.etag))
    }

    /// Look `name`'s `doctype` document up.
    ///
    /// # Errors
    ///
    /// [`PackageError::Io`] for a read failure other than absence or a
    /// failed check (permission denied, say) — a cache fuzi can't read is
    /// not one it may quietly refetch around.
    pub fn lookup(
        &self,
        registry: &Registry,
        name: &PackageName,
        doctype: Doctype,
    ) -> Result<CacheLookup, FuziError> {
        let path = self.entry_path(registry, name, doctype);
        let url = registry.packument_url(name);
        Ok(
            match Self::read_entry(&path, &url, EntryKind::of(doctype))? {
                CacheLookup::Hit((etag, body)) => match Packument::from_json(&body, name) {
                    Ok(packument) => CacheLookup::Hit(CachedPackument { etag, packument }),
                    Err(why) => CacheLookup::Corrupt {
                        path,
                        why: format!("body: {why}"),
                    },
                },
                CacheLookup::Absent => CacheLookup::Absent,
                CacheLookup::Corrupt { path, why } => CacheLookup::Corrupt { path, why },
            },
        )
    }

    /// Look `name@version`'s own document up, held to `integrity` (the
    /// package document's): an entry whose integrity differs is corrupt.
    ///
    /// # Errors
    ///
    /// As [`MetadataCache::lookup`].
    pub fn lookup_version(
        &self,
        registry: &Registry,
        name: &PackageName,
        version: &NpmVersion,
        integrity: &str,
    ) -> Result<CacheLookup<VersionDocument>, FuziError> {
        let path = self.version_entry_path(registry, name, version);
        let url = registry.version_url(name, version);
        Ok(match Self::read_entry(&path, &url, EntryKind::Version)? {
            CacheLookup::Hit((_, body)) => {
                match VersionDocument::from_json(&body, name, version, integrity) {
                    Ok(document) => CacheLookup::Hit(document),
                    Err(why) => CacheLookup::Corrupt {
                        path,
                        why: format!("body: {why}"),
                    },
                }
            }
            CacheLookup::Absent => CacheLookup::Absent,
            CacheLookup::Corrupt { path, why } => CacheLookup::Corrupt { path, why },
        })
    }

    /// Read the entry at `path` whole and check it against `url` and
    /// `kind`: its `ETag` and its body, unparsed.
    fn read_entry(
        path: &Path,
        url: &str,
        kind: EntryKind,
    ) -> Result<CacheLookup<RawEntry>, FuziError> {
        let corrupt = |why: String| {
            Ok(CacheLookup::Corrupt {
                path: path.to_path_buf(),
                why,
            })
        };
        let mut bytes = match fuz_sys::secure_file::load_bounded_file(
            path,
            // The header, its newline, and the body.
            kind.max_size() + MAX_HEADER_LEN + 1,
        ) {
            Ok(bytes) => bytes,
            Err(SecureFileError::NotFound(_)) => return Ok(CacheLookup::Absent),
            Err(
                e @ (SecureFileError::Symlink(_)
                | SecureFileError::NotRegularFile(_)
                | SecureFileError::FileTooLarge(..)),
            ) => return corrupt(e.to_string()),
            Err(e) => return Err(cache_read_failure(e)),
        };
        let Some(split) = bytes.iter().position(|&b| b == b'\n') else {
            return corrupt("no header line".into());
        };
        if split as u64 > MAX_HEADER_LEN {
            return corrupt("header line over its cap".into());
        }
        if (bytes.len() - split - 1) as u64 > kind.max_size() {
            return corrupt("body over the document's cap".into());
        }
        let header = match check_header(&bytes[..split], url, kind) {
            Ok(header) => header,
            Err(why) => return corrupt(why),
        };
        // The body in place: the header and its newline shifted out.
        bytes.drain(..=split);
        let body = bytes;
        if header.body_len != body.len() as u64 {
            return corrupt(format!(
                "body is {} bytes, header says {}",
                body.len(),
                header.body_len
            ));
        }
        if blake3::hash(&body).to_hex().as_str() != header.body_blake3 {
            return corrupt("body blake3 mismatch".into());
        }
        Ok(CacheLookup::Hit((header.etag, body)))
    }

    /// Store `body` (a checked document) as `name`'s `doctype` entry,
    /// replacing any.
    ///
    /// # Errors
    ///
    /// [`PackageError::Io`] when the directory or file can't be written.
    pub fn store(
        &self,
        registry: &Registry,
        name: &PackageName,
        doctype: Doctype,
        etag: Option<&str>,
        body: &[u8],
    ) -> Result<(), FuziError> {
        self.store_entry(
            registry,
            &self.entry_path(registry, name, doctype),
            registry.packument_url(name),
            EntryKind::of(doctype),
            etag,
            body,
        )
    }

    /// Store `body` (a checked per-version document) as `name@version`'s
    /// entry, replacing any.
    ///
    /// # Errors
    ///
    /// As [`MetadataCache::store`].
    pub fn store_version(
        &self,
        registry: &Registry,
        name: &PackageName,
        version: &NpmVersion,
        body: &[u8],
    ) -> Result<(), FuziError> {
        self.store_entry(
            registry,
            &self.version_entry_path(registry, name, version),
            registry.version_url(name, version),
            EntryKind::Version,
            None,
            body,
        )
    }

    fn store_entry(
        &self,
        registry: &Registry,
        path: &Path,
        url: String,
        kind: EntryKind,
        etag: Option<&str>,
        body: &[u8],
    ) -> Result<(), FuziError> {
        let io = |what, source| -> FuziError { PackageError::Io { what, source }.into() };
        let header = EntryHeader {
            etag: etag.map(str::to_owned),
            fetched_at: fuz_sys::rfc3339_now(),
            url,
            doctype: kind,
            body_len: body.len() as u64,
            body_blake3: blake3::hash(body).to_hex().to_string(),
        };
        let mut entry = serde_json::to_vec(&header)
            .map_err(|e| io("encode npm metadata cache header", std::io::Error::other(e)))?;
        entry.push(b'\n');
        entry.extend_from_slice(body);
        let dir = self.host_dir(registry);
        fuz_sys::fs::create_dir_all_mode(&dir, fuz_sys::SECURE_DIR_MODE)
            .map_err(|e| io("create npm metadata cache dir", e))?;
        fuz_sys::fs::write_atomic(path, &entry, fuz_sys::SECURE_FILE_MODE)
            .map_err(|e| io("write npm metadata cache entry", e))
    }

    /// Remove `write_atomic` temps a crashed run stranded in `registry`'s
    /// directory, once an hour old. Best-effort and silent.
    pub fn sweep_stale_temps(&self, registry: &Registry) {
        sweep_temps_at(&self.host_dir(registry), SystemTime::now());
    }
}

/// Parse a header line and check that it names `url` and `kind`.
fn check_header(line: &[u8], url: &str, kind: EntryKind) -> Result<EntryHeader, String> {
    let header: EntryHeader = serde_json::from_slice(line).map_err(|e| format!("header: {e}"))?;
    if header.url != url || header.doctype != kind {
        return Err(format!(
            "header names {} ({:?}), not {url} ({kind:?})",
            header.url, header.doctype
        ));
    }
    Ok(header)
}

/// A cache read that failed for a reason other than absence or a check.
fn cache_read_failure(e: SecureFileError) -> FuziError {
    PackageError::Io {
        what: "read npm metadata cache entry",
        source: std::io::Error::other(e),
    }
    .into()
}

/// [`MetadataCache::sweep_stale_temps`] at a given `now`. An entry never starts
/// with `.` (a name can't, a scope starts with `@`, a hashed one with `#`), so
/// `.` plus `.tmp.` names only a temp.
fn sweep_temps_at(dir: &Path, now: SystemTime) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with('.') || !name.contains(".tmp.") {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .filter(std::fs::Metadata::is_file)
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= TEMP_STALE_AGE);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn name(raw: &str) -> PackageName {
        PackageName::parse(raw).unwrap()
    }

    fn body(name: &str) -> Vec<u8> {
        format!(r#"{{"name":"{name}","versions":{{}},"modified":"2026-01-01T00:00:00Z"}}"#)
            .into_bytes()
    }

    fn fixture() -> (tempfile::TempDir, MetadataCache, Registry) {
        let dir = tempfile::tempdir().unwrap();
        let cache = MetadataCache::at(dir.path().join("npm-meta"));
        (dir, cache, Registry::npmjs())
    }

    #[test]
    fn store_then_lookup_round_trips_with_modes() {
        let (_d, cache, registry) = fixture();
        let n = name("@Scope/Pkg");
        assert!(matches!(
            cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap(),
            CacheLookup::Absent
        ));
        cache
            .store(
                &registry,
                &n,
                Doctype::Abbreviated,
                Some("\"e1\""),
                &body("@Scope/Pkg"),
            )
            .unwrap();
        let path = cache.entry_path(&registry, &n, Doctype::Abbreviated);
        assert!(path.ends_with("npm-meta/registry.npmjs.org/@!scope%2f!pkg.abbrev.json"));
        let CacheLookup::Hit(hit) = cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap()
        else {
            panic!("expected a hit");
        };
        assert_eq!(hit.etag.as_deref(), Some("\"e1\""));
        assert_eq!(hit.packument.name, "@Scope/Pkg");
        // The other document is its own entry.
        assert!(matches!(
            cache.lookup(&registry, &n, Doctype::Full).unwrap(),
            CacheLookup::Absent
        ));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&cache.host_dir(&registry)), 0o700);
        assert_eq!(mode(cache.host_dir(&registry).parent().unwrap()), 0o700);
        // The file is the header line and the body exactly.
        let raw = std::fs::read(&path).unwrap();
        let split = raw.iter().position(|&b| b == b'\n').unwrap();
        assert_eq!(&raw[split + 1..], body("@Scope/Pkg").as_slice());
        let header: serde_json::Value = serde_json::from_slice(&raw[..split]).unwrap();
        assert_eq!(header["doctype"], "abbrev");
        assert_eq!(header["url"], "https://registry.npmjs.org/@Scope%2fPkg");
        assert!(fuz_sys::is_rfc3339_utc_seconds(
            header["fetched_at"].as_str().unwrap()
        ));
    }

    #[test]
    fn names_differing_only_in_case_get_distinct_entries() {
        let (_d, cache, registry) = fixture();
        let (upper, lower) = (name("JSONStream"), name("jsonstream"));
        cache
            .store(
                &registry,
                &upper,
                Doctype::Abbreviated,
                None,
                &body("JSONStream"),
            )
            .unwrap();
        cache
            .store(
                &registry,
                &lower,
                Doctype::Abbreviated,
                None,
                &body("jsonstream"),
            )
            .unwrap();
        for n in [&upper, &lower] {
            let CacheLookup::Hit(hit) = cache.lookup(&registry, n, Doctype::Abbreviated).unwrap()
            else {
                panic!("expected a hit for {n}");
            };
            assert_eq!(hit.packument.name, n.as_str());
        }
    }

    #[test]
    fn every_corruption_is_a_corrupt_lookup() {
        let (_d, cache, registry) = fixture();
        let n = name("a");
        let good = || {
            cache
                .store(&registry, &n, Doctype::Abbreviated, Some("e"), &body("a"))
                .unwrap();
            std::fs::read(cache.entry_path(&registry, &n, Doctype::Abbreviated)).unwrap()
        };
        let path = cache.entry_path(&registry, &n, Doctype::Abbreviated);
        let corrupt_with = |bytes: Vec<u8>, want: &str| {
            std::fs::write(&path, bytes).unwrap();
            match cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap() {
                CacheLookup::Corrupt { why, .. } => assert!(why.contains(want), "{why}"),
                other => panic!("expected corrupt ({want}), got {other:?}"),
            }
        };
        let raw = good();
        // A flipped body byte (same length): blake3.
        let mut flipped = raw.clone();
        *flipped.last_mut().unwrap() = b' ';
        corrupt_with(flipped, "blake3");
        // A truncated body: length.
        corrupt_with(raw[..raw.len() - 1].to_vec(), "bytes");
        // No newline.
        corrupt_with(b"{}".to_vec(), "no header line");
        // A header with an unknown field.
        let text = String::from_utf8(raw).unwrap();
        corrupt_with(
            text.replacen("{\"etag\"", "{\"x\":1,\"etag\"", 1)
                .into_bytes(),
            "header",
        );
        // Another package's entry copied over this one.
        corrupt_with(
            text.replacen(
                "https://registry.npmjs.org/a",
                "https://registry.npmjs.org/b",
                1,
            )
            .into_bytes(),
            "header names",
        );
        // Another document's entry copied over this one.
        corrupt_with(
            text.replacen("\"doctype\":\"abbrev\"", "\"doctype\":\"full\"", 1)
                .into_bytes(),
            "header names",
        );
        // A body that hashes right but isn't this package's document.
        let other = body("b");
        let header = format!(
            r#"{{"etag":null,"fetched_at":"2026-01-01T00:00:00Z","url":"https://registry.npmjs.org/a","doctype":"abbrev","body_len":{},"body_blake3":"{}"}}"#,
            other.len(),
            blake3::hash(&other).to_hex()
        );
        let mut entry = header.into_bytes();
        entry.push(b'\n');
        entry.extend_from_slice(&other);
        corrupt_with(entry, "not the package asked for");
        // A symlink in its place.
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
        assert!(matches!(
            cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap(),
            CacheLookup::Corrupt { .. }
        ));
        // A store replaces the symlink itself.
        let _ = good();
        assert!(matches!(
            cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap(),
            CacheLookup::Hit(_)
        ));
    }

    #[test]
    fn an_entry_over_the_cap_is_corrupt_not_read() {
        let (_d, cache, registry) = fixture();
        let n = name("a");
        cache
            .store(&registry, &n, Doctype::Abbreviated, None, &body("a"))
            .unwrap();
        let path = cache.entry_path(&registry, &n, Doctype::Abbreviated);
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(MAX_HEADER_LEN + Doctype::Abbreviated.max_size() + 2)
            .unwrap();
        assert!(matches!(
            cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap(),
            CacheLookup::Corrupt { .. }
        ));
    }

    #[test]
    fn each_part_is_held_to_its_own_cap() {
        let (_d, cache, registry) = fixture();
        let n = name("a");
        let path = cache.entry_path(&registry, &n, Doctype::Abbreviated);
        // A header line over its cap (a huge ETag), body tiny.
        let etag = "e".repeat(usize::try_from(MAX_HEADER_LEN).unwrap());
        cache
            .store(&registry, &n, Doctype::Abbreviated, Some(&etag), &body("a"))
            .unwrap();
        match cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap() {
            CacheLookup::Corrupt { why, .. } => assert!(why.contains("header line"), "{why}"),
            other => panic!("expected corrupt, got {other:?}"),
        }
        // Just under the cap, it reads.
        let etag = "e".repeat(usize::try_from(MAX_HEADER_LEN).unwrap() - 300);
        cache
            .store(&registry, &n, Doctype::Abbreviated, Some(&etag), &body("a"))
            .unwrap();
        assert!(matches!(
            cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap(),
            CacheLookup::Hit(_)
        ));
        // A body over the document's cap, inside the file's total: corrupt.
        let raw = std::fs::read(&path).unwrap();
        let split = raw.iter().position(|&b| b == b'\n').unwrap();
        let header = String::from_utf8(raw[..split].to_vec()).unwrap();
        let mut entry = header.into_bytes();
        entry.push(b'\n');
        std::fs::write(&path, &entry).unwrap();
        // Sparse: the body is a hole of zeros one byte over the cap.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(entry.len() as u64 + Doctype::Abbreviated.max_size() + 1)
            .unwrap();
        match cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap() {
            CacheLookup::Corrupt { why, .. } => assert!(why.contains("body over"), "{why}"),
            other => panic!("expected corrupt, got {other:?}"),
        }
    }

    #[test]
    fn the_header_reads_without_the_body() {
        let (_d, cache, registry) = fixture();
        let n = name("a");
        assert!(matches!(
            cache
                .lookup_header(&registry, &n, Doctype::Abbreviated)
                .unwrap(),
            CacheLookup::Absent
        ));
        cache
            .store(
                &registry,
                &n,
                Doctype::Abbreviated,
                Some("\"e\""),
                &body("a"),
            )
            .unwrap();
        let path = cache.entry_path(&registry, &n, Doctype::Abbreviated);
        // A body that fails every check: the header alone still answers.
        let mut raw = std::fs::read(&path).unwrap();
        raw.truncate(raw.iter().position(|&b| b == b'\n').unwrap() + 1);
        raw.extend_from_slice(b"not even json");
        std::fs::write(&path, &raw).unwrap();
        let CacheLookup::Hit(etag) = cache
            .lookup_header(&registry, &n, Doctype::Abbreviated)
            .unwrap()
        else {
            panic!("expected the header");
        };
        assert_eq!(etag.as_deref(), Some("\"e\""));
        assert!(matches!(
            cache.lookup(&registry, &n, Doctype::Abbreviated).unwrap(),
            CacheLookup::Corrupt { .. }
        ));
        // The other document's header is not this one's.
        assert!(matches!(
            cache.lookup_header(&registry, &n, Doctype::Full).unwrap(),
            CacheLookup::Absent
        ));
        std::fs::copy(&path, cache.entry_path(&registry, &n, Doctype::Full)).unwrap();
        assert!(matches!(
            cache.lookup_header(&registry, &n, Doctype::Full).unwrap(),
            CacheLookup::Corrupt { .. }
        ));
        // No newline within the cap: corrupt.
        std::fs::write(
            &path,
            vec![b'x'; usize::try_from(MAX_HEADER_LEN).unwrap() + 2],
        )
        .unwrap();
        match cache
            .lookup_header(&registry, &n, Doctype::Abbreviated)
            .unwrap()
        {
            CacheLookup::Corrupt { why, .. } => assert!(why.contains("over its cap"), "{why}"),
            other => panic!("expected corrupt, got {other:?}"),
        }
    }

    #[test]
    fn version_documents_have_entries_of_their_own() {
        const SHA: &str = "sha512-2YU/U7NOZETqZwyug2CM/tGF361yMEq6XwRvs1pArKGUixpLTbPKUN8oFuDi26Vtzj0QDuullT3NEAuRW4j0FQ==";
        let v = |text: &str| NpmVersion::parse(text).unwrap();
        let (_d, cache, registry) = fixture();
        let n = name("@Scope/Pkg");
        let rc = v("1.0.0-RC.1");
        let path = cache.version_entry_path(&registry, &n, &rc);
        assert!(
            path.ends_with("registry.npmjs.org/@!scope%2f!pkg@1.0.0-!r!c.1.version.json"),
            "{path:?}"
        );
        let long = v(&("1.0.0-".to_string() + &"a".repeat(200)));
        let hashed = cache.version_entry_path(&registry, &n, &long);
        let file = hashed.file_name().unwrap().to_str().unwrap();
        assert!(
            file.starts_with('#') && file.ends_with(".version.json"),
            "{file}"
        );
        assert!(file.len() < 255);

        let body = format!(
            r#"{{"name":"@Scope/Pkg","version":"1.0.0-RC.1","libc":["glibc"],"dist":{{"tarball":"https://registry.npmjs.org/x.tgz","integrity":"{SHA}"}}}}"#
        );
        assert!(matches!(
            cache.lookup_version(&registry, &n, &rc, SHA).unwrap(),
            CacheLookup::Absent
        ));
        cache
            .store_version(&registry, &n, &rc, body.as_bytes())
            .unwrap();
        let CacheLookup::Hit(document) = cache.lookup_version(&registry, &n, &rc, SHA).unwrap()
        else {
            panic!("expected a hit");
        };
        assert_eq!(document.meta.libc, vec![Some("glibc".to_string())]);
        let raw = std::fs::read(&path).unwrap();
        let split = raw.iter().position(|&b| b == b'\n').unwrap();
        let header: serde_json::Value = serde_json::from_slice(&raw[..split]).unwrap();
        assert_eq!(header["doctype"], "version");
        assert_eq!(header["etag"], serde_json::Value::Null);
        assert_eq!(
            header["url"],
            "https://registry.npmjs.org/@Scope%2fPkg/1.0.0-RC.1"
        );
        // Held to another integrity, the entry is corrupt.
        assert!(matches!(
            cache
                .lookup_version(&registry, &n, &rc, "sha512-other")
                .unwrap(),
            CacheLookup::Corrupt { .. }
        ));
        // Another version's entry copied over this one is corrupt.
        let two = v("2.0.0");
        std::fs::copy(&path, cache.version_entry_path(&registry, &n, &two)).unwrap();
        assert!(matches!(
            cache.lookup_version(&registry, &n, &two, SHA).unwrap(),
            CacheLookup::Corrupt { .. }
        ));
    }

    #[test]
    fn the_sweep_removes_only_old_temps() {
        let (_d, cache, registry) = fixture();
        let n = name("a");
        cache
            .store(&registry, &n, Doctype::Abbreviated, None, &body("a"))
            .unwrap();
        let dir = cache.host_dir(&registry);
        let temp = dir.join(".a.abbrev.json.tmp.4242");
        std::fs::write(&temp, b"partial").unwrap();
        let now = SystemTime::now();
        sweep_temps_at(&dir, now);
        assert!(temp.exists(), "a fresh temp may be a live run's");
        sweep_temps_at(&dir, now + TEMP_STALE_AGE + Duration::from_secs(1));
        assert!(!temp.exists());
        assert!(
            cache
                .entry_path(&registry, &n, Doctype::Abbreviated)
                .exists()
        );
    }
}
