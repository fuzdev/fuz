//! [`NpmMetadata`]: the npm registry as the resolver's `MetadataSource`,
//! over a run's [`MetadataSession`].
//!
//! - **Versions** come from the abbreviated document, parsed once per name:
//!   deprecated by npm's truthiness, promoted `dist-tags.latest` when it is
//!   a listed version, unusable when it has no sha512 integrity or a tarball
//!   URL the resolved-URL policy refuses.
//! - **A manifest** is built lazily, one version at a time
//!   (`manifest`'s module). `libc`, which only the full shapes carry, comes
//!   from the version's own document, read only for a version whose
//!   abbreviated entry declares `os` or `cpu`; that document's
//!   `dist.integrity` must equal the abbreviated one's. When the registry
//!   refuses the version's own document (a `404`, or another permanent
//!   refusal) though the package document lists the version, or offline
//!   has never cached it, the full document's entry for it answers instead,
//!   held to the same integrity.
//! - **Release age** takes the abbreviated document's `modified` first: a
//!   document last changed before the cutoff lists no version younger, with
//!   no fetch. Otherwise the full document's `time` answers; a version the
//!   full document lacks even after its refetch (it lags the abbreviated
//!   one) has an unknown age, which the cooldown holds back.
//! - **Verification** is the registry signature check, with the publish
//!   time from the full document when the run already holds it.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use fuz_crypto::ContentHash;
use fuz_package::{
    DependencyMaps, MetadataSource, NamePattern, PublishedVersion, ReleaseAge, Unusable,
    VersionList,
};

use crate::integrity::{Integrity, IntegrityParse};
use crate::registry::{
    Deprecation, Doctype, MetadataSession, PackageName, PackumentSource, VERSION_INTEGRITY_DIFFERS,
    VersionMeta, verify_registry_signatures,
};
use crate::semver::{NpmSemver, NpmVersion};
use crate::{FuziError, MetadataMissCause};

use super::fuzi_lock::BundledChild;
use super::manifest::{NpmManifest, registry_manifest};

/// What an npm version carries that the resolver core never reads, for the
/// lock and the installer.
///
/// Everything `fuzi.lock` writes of a version beyond its edges is here as
/// the manifest declared it, so a lock written from a kept version (a
/// [`LockedManifest::Held`](fuz_package::LockedManifest::Held) read from the
/// lock) has the same bytes as one written from a fresh pick: the declared
/// maps with their raw `peerDependenciesMeta`, the raw platform arrays, the
/// raw deprecation and `engines`, and the bundled children. The writer never
/// re-derives them from the parsed edges or axes, which are lossy (one edge
/// per name, `["any"]` read as no filter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmExtra {
    /// The tarball's sha512 integrity.
    pub integrity: Integrity,
    /// The tarball URL, past the resolved-URL policy.
    pub resolved: String,
    /// Whether the package declares an install script (never run).
    pub has_install_script: bool,
    /// The names its tarball bundles: `bundleDependencies` as npm
    /// normalizes it and writes it to `package-lock.json`, in declared
    /// order; empty when it bundles nothing. Bundled names are no registry edges,
    /// and only an install that would place such a package refuses it.
    pub bundled: Vec<String>,
    /// The deprecation, as declared, for the lock and the deprecated-pick
    /// note: the registry's, or a lock entry's.
    pub deprecated: Option<Deprecation>,
    /// `engines`, raw; `None` when JS-falsy or `{}` (npm's
    /// `metaFieldFromPkg` rule).
    pub engines: Option<serde_json::Value>,
    /// The declared dependency maps (`dev_dependencies` empty), npm's
    /// `optionalDedupe` applied: a name in `optional_dependencies` is not in
    /// `dependencies`.
    pub declared: DependencyMaps,
    /// `peerDependenciesMeta`, raw; `None` when JS-falsy or `{}`.
    pub peer_dependencies_meta: Option<serde_json::Value>,
    /// The `os` tokens, as declared.
    pub os: Vec<String>,
    /// The `cpu` tokens, as declared.
    pub cpu: Vec<String>,
    /// The `libc` tokens, as declared: a `null` element is kept (the
    /// platform axes read the list as the one token `null`, which no
    /// detected libc matches).
    pub libc: Vec<Option<String>>,
    /// The packages its tarball carries (`inBundle` children), by path
    /// under it (`node_modules/…`): read from the tarball as the lock is
    /// written (`read_bundles`), or kept from the `fuzi.lock` that holds
    /// them; `None` until then, and empty when the read keeps none.
    pub bundled_children: Option<BTreeMap<String, BundledChild>>,
}

/// A raw manifest field as npm's lock keeps it: `None` when JS-falsy or an
/// empty object or array (`metaFieldFromPkg`: `Object.keys(val).length`).
#[must_use]
pub fn kept_raw(value: Option<&serde_json::Value>) -> Option<serde_json::Value> {
    use serde_json::Value;
    value
        .filter(|v| match v {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
            Value::String(s) => !s.is_empty(),
            Value::Array(items) => !items.is_empty(),
            Value::Object(map) => !map.is_empty(),
        })
        .cloned()
}

/// A cooldown exemption's key: an exact package name, or every name in a
/// scope (`@scope/*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NpmNamePattern {
    /// One package.
    Name(PackageName),
    /// Every package of the scope (`@scope/*`), kept as `@scope/`.
    Scope(String),
}

impl NpmNamePattern {
    /// Read a pattern: `@scope/*` with a scope a name could carry, or a
    /// valid package name; `None` for anything else.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if let Some(scope) = text.strip_suffix("/*") {
            // The scope must be one a real name could carry.
            return (scope.starts_with('@') && PackageName::parse(&format!("{scope}/x")).is_ok())
                .then(|| Self::Scope(format!("{scope}/")));
        }
        PackageName::parse(text).ok().map(Self::Name)
    }
}

impl NamePattern<PackageName> for NpmNamePattern {
    fn matches(&self, name: &PackageName) -> bool {
        match self {
            Self::Name(exact) => exact == name,
            Self::Scope(prefix) => name.as_str().starts_with(prefix.as_str()),
        }
    }
}

/// The npm registry as the resolver's metadata source (module doc).
#[derive(Debug)]
pub struct NpmMetadata<P> {
    session: MetadataSession<P>,
    lists: Mutex<HashMap<PackageName, VersionList<NpmSemver>>>,
}

impl<P: PackumentSource + Sync> NpmMetadata<P> {
    /// A source over `source`, with a fresh session.
    #[must_use]
    pub fn new(source: P) -> Self {
        Self {
            session: MetadataSession::new(source),
            lists: Mutex::new(HashMap::new()),
        }
    }

    /// The run's session (its memo, and the source underneath).
    #[must_use]
    pub const fn session(&self) -> &MetadataSession<P> {
        &self.session
    }

    /// `name`'s abbreviated document, holding `version`.
    async fn entry(
        &self,
        name: &PackageName,
        version: &NpmVersion,
    ) -> Result<(Arc<crate::registry::Packument>, String), FuziError> {
        let key = version.to_string();
        let document = self
            .session
            .version(name, &key, Doctype::Abbreviated)
            .await?;
        Ok((document, key))
    }
}

/// Why `meta` can be seen but never selected, or `None`: no sha512
/// integrity (none, sha1 only, or one that doesn't parse), or a tarball URL
/// the resolved-URL policy refuses.
fn unusable(meta: &VersionMeta) -> Option<Unusable> {
    match Integrity::parse(meta.dist.integrity.as_deref()) {
        IntegrityParse::Ok(_) => {}
        IntegrityParse::Missing | IntegrityParse::Sha1Only | IntegrityParse::Malformed(_) => {
            return Some(Unusable::NoIntegrity);
        }
    }
    meta.checked_tarball()
        .err()
        .map(|reason| Unusable::ArtifactRefused {
            detail: reason.why(),
        })
}

/// The package document's integrity disagreeing with a version's own.
fn integrity_differs(name: &PackageName) -> FuziError {
    FuziError::PackumentMalformed {
        name: name.to_string(),
        detail: VERSION_INTEGRITY_DIFFERS.to_string(),
    }
}

impl<P: PackumentSource + Sync> MetadataSource for NpmMetadata<P> {
    type Scheme = NpmSemver;
    type Name = PackageName;
    type Extra = NpmExtra;
    type Pattern = NpmNamePattern;
    type Error = FuziError;

    async fn versions(&self, name: &PackageName) -> Result<VersionList<NpmSemver>, FuziError> {
        let held = self
            .lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned();
        if let Some(list) = held {
            return Ok(list);
        }
        let document = self.session.packument(name, Doctype::Abbreviated).await?;
        let mut versions = Vec::with_capacity(document.versions.len());
        for (key, meta) in &document.versions {
            // Checked at load: every key is a canonical version.
            let version = NpmVersion::parse(key).map_err(|e| FuziError::PackumentMalformed {
                name: name.to_string(),
                detail: format!("version key {key:?}: {e}"),
            })?;
            versions.push(PublishedVersion {
                version,
                deprecated: meta.deprecated.is_some(),
                unusable: unusable(meta),
            });
        }
        let promoted = document
            .dist_tags
            .get("latest")
            .filter(|latest| document.versions.contains_key(latest.as_str()))
            .and_then(|latest| NpmVersion::parse(latest).ok());
        let list = VersionList { versions, promoted };
        self.lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.clone(), list.clone());
        Ok(list)
    }

    async fn manifest(
        &self,
        name: &PackageName,
        version: &NpmVersion,
    ) -> Result<NpmManifest, FuziError> {
        let (document, key) = self.entry(name, version).await?;
        let Some(meta) = document.versions.get(&key) else {
            // `version` holds it, or refuses.
            return Err(FuziError::VersionNotFound {
                name: name.to_string(),
                version: key,
            });
        };
        let libc = if meta.os.is_empty() && meta.cpu.is_empty() {
            Vec::new()
        } else {
            // A version with no integrity is unusable, so never selected;
            // with nothing to hold the other document to, it differs.
            let Some(expected) = meta.dist.integrity.as_deref() else {
                return Err(integrity_differs(name));
            };
            match self.session.version_document(name, version, expected).await {
                Ok(own) => own.meta.libc.clone(),
                // The package document lists the version, so the registry's
                // refusal of its own document is no answer about the
                // version: the full document's entry is. Offline, a version
                // document never cached (an online run took this same
                // fallback) is the same: the cached full document answers.
                // A corrupt one is not: online, it heals.
                Err(
                    FuziError::VersionNotFound { .. }
                    | FuziError::MetadataFetchPermanent { .. }
                    | FuziError::OfflineMetadataMiss {
                        cause: MetadataMissCause::Absent,
                        ..
                    },
                ) => {
                    let full = self.session.version(name, &key, Doctype::Full).await?;
                    let Some(entry) = full.versions.get(&key) else {
                        // `version` holds it, or refuses.
                        return Err(FuziError::VersionNotFound {
                            name: name.to_string(),
                            version: key,
                        });
                    };
                    if entry.dist.integrity.as_deref() != Some(expected) {
                        return Err(integrity_differs(name));
                    }
                    entry.libc.clone()
                }
                Err(e) => return Err(e),
            }
        };
        registry_manifest(name, meta, &libc)
    }

    async fn release_age(
        &self,
        name: &PackageName,
        version: &NpmVersion,
        cutoff: SystemTime,
    ) -> Result<ReleaseAge, FuziError> {
        let abbreviated = self.session.packument(name, Doctype::Abbreviated).await?;
        // No version is newer than the document that lists it.
        if abbreviated
            .modified_at()
            .is_some_and(|modified| modified < cutoff)
        {
            return Ok(ReleaseAge::Older);
        }
        drop(abbreviated);
        let key = version.to_string();
        let full = match self.session.version(name, &key, Doctype::Full).await {
            Ok(full) => full,
            // The full document lags the abbreviated one: no age to read,
            // so the cooldown holds the candidate back.
            Err(FuziError::VersionNotFound { .. }) => return Ok(ReleaseAge::Unknown),
            Err(e) => return Err(e),
        };
        Ok(match full.published_at(&key) {
            Some(published) if published < cutoff => ReleaseAge::Older,
            Some(published) => ReleaseAge::Younger { published },
            None => ReleaseAge::Unknown,
        })
    }

    async fn verify(&self, name: &PackageName, version: &NpmVersion) -> Result<(), FuziError> {
        let (document, key) = self.entry(name, version).await?;
        let Some(meta) = document.versions.get(&key) else {
            return Err(FuziError::VersionNotFound {
                name: name.to_string(),
                version: key,
            });
        };
        let Some(integrity) = meta.dist.integrity.as_deref() else {
            return Err(FuziError::RegistrySignatureMissing {
                name: name.to_string(),
                version: key,
            });
        };
        let published = self
            .session
            .held(name, Doctype::Full)
            .and_then(|full| full.published_at(&key));
        verify_registry_signatures(
            name.as_str(),
            &key,
            integrity,
            &meta.dist.signatures,
            published,
        )
    }

    fn check_anchor(
        &self,
        name: &PackageName,
        version: &NpmVersion,
        manifest: &NpmManifest,
        anchor: &ContentHash,
    ) -> Result<(), FuziError> {
        let registry = manifest.extra.integrity.content_hash();
        if registry == anchor {
            return Ok(());
        }
        Err(FuziError::LockIntegrityDiffers {
            name: name.to_string(),
            version: version.to_string(),
            lock: anchor.to_sri(),
            registry: registry.to_sri(),
        })
    }
}
