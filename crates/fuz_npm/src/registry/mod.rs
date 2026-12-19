//! The npm registry metadata client: package names and their URLs, the
//! packument model, the on-disk metadata cache, and the sources a resolver
//! reads packuments from.
//!
//! - `name` — [`PackageName`], validated before any URL or path is built
//!   from it.
//! - `endpoint` — [`Registry`], the base URL, held to the resolved-URL policy.
//! - `packument` — [`Packument`], [`VersionMeta`], and the per-version
//!   [`VersionDocument`], unknown fields ignored, and the release cooldown's
//!   data rule ([`publish_times`]).
//! - `cache` — [`MetadataCache`] under `~/.fuz/cache/npm-meta/`.
//! - `online` — [`OnlineMetadata`], the registry over HTTPS through the cache.
//! - `signatures` — [`verify_registry_signatures`] against the keys fuzi
//!   ships ([`NPM_REGISTRY_KEYS`]).
//! - `source` — [`PackumentSource`], [`OfflineMetadata`], `FixtureMetadata`
//!   (tests only: the `test_fixtures` feature), and [`MetadataSession`] (the
//!   memo and the refetch-once rule).
//!
//! The resolver's npm source (`NpmMetadata`), the cooldown policy, and lock
//! writing live elsewhere (`crate::resolve`, and the locks to come): this is
//! what one reads.

mod cache;
mod endpoint;
mod name;
mod online;
mod packument;
mod signatures;
mod source;

pub use cache::{CacheLookup, CachedPackument, MAX_HEADER_LEN, MetadataCache};
pub use endpoint::{DEFAULT_REGISTRY, Registry};
pub use name::{InvalidPackageName, MAX_CACHE_STEM, MAX_PACKAGE_NAME_LEN, PackageName};
pub use online::OnlineMetadata;
pub use packument::{
    ACCEPT_ABBREVIATED, ACCEPT_FULL, DependencySpecs, Deprecation, Dist, Doctype,
    MAX_ABBREVIATED_SIZE, MAX_FULL_SIZE, MAX_VERSION_DOCUMENT_SIZE, Packument, PublishTimes,
    RegistrySignature, VERSION_INTEGRITY_DIFFERS, VersionDocument, VersionMeta, format_timestamp,
    parse_timestamp, publish_times,
};
pub use signatures::{NPM_REGISTRY_KEYS, RegistryKey, verify_registry_signatures};
#[cfg(any(test, feature = "test_fixtures"))]
pub use source::FixtureMetadata;
pub use source::{MetadataSession, OfflineMetadata, PackumentSource};
