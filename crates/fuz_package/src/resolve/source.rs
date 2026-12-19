//! Where the resolver reads metadata: the [`MetadataSource`] trait and what
//! it returns.

use std::fmt::{Debug, Display};
use std::future::Future;
use std::hash::Hash;
use std::time::SystemTime;

use fuz_crypto::ContentHash;

use super::model::Manifest;
use super::scheme::VersionScheme;

/// A version of the source's scheme.
pub type VersionOf<M> = <<M as MetadataSource>::Scheme as VersionScheme>::Version;
/// A range of the source's scheme.
pub type RangeOf<M> = <<M as MetadataSource>::Scheme as VersionScheme>::Range;
/// A line of the source's scheme.
pub type LineOf<M> = <<M as MetadataSource>::Scheme as VersionScheme>::Line;
/// A manifest as the source's types spell it.
pub type ManifestOf<M> = Manifest<
    <M as MetadataSource>::Scheme,
    <M as MetadataSource>::Name,
    <M as MetadataSource>::Extra,
>;

/// A package registry's metadata, as the resolver reads it: the versions of
/// a name, one version's manifest, a version's age against the cooldown,
/// and the trust check on a new selection.
///
/// Every method answers afresh; the resolver memoizes what it reads for the
/// run, so an implementation keeps no run state of its own beyond what its
/// ecosystem needs (npm's refetch-once rule, in `fuz_npm`).
///
/// **Not object-safe**: the methods return `impl Future` (RPITIT); the
/// resolver takes a source as a generic bound, like `TarballSource`.
pub trait MetadataSource: Sync {
    /// The source's versions, ranges, and lines.
    type Scheme: VersionScheme;
    /// A package name, already validated by the source's grammar. Its `Ord`
    /// is the order names are visited and reported in.
    type Name: Ord + Eq + Hash + Clone + Display + Debug + Send + Sync;
    /// What a version carries that the resolver core never reads (npm: the
    /// integrity, `hasInstallScript`, the resolved URL), passed through to
    /// the output for the lock and the installer.
    type Extra: Clone + Debug + Send + Sync;
    /// A key of the cooldown's exemptions (npm: an exact name or
    /// `@scope/*`).
    type Pattern: NamePattern<Self::Name> + Clone + Debug + Send + Sync;
    /// The source's own failure. The resolver returns it untouched
    /// ([`ResolveError::Source`](super::ResolveError::Source)) for the caller
    /// to classify.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Every published version of `name`, in any order.
    fn versions(
        &self,
        name: &Self::Name,
    ) -> impl Future<Output = Result<VersionList<Self::Scheme>, Self::Error>> + Send;

    /// One version's manifest: its dependency edges already parsed (names
    /// before anything else, specs classified), its platform axes and bins,
    /// and its [`MetadataSource::Extra`].
    fn manifest(
        &self,
        name: &Self::Name,
        version: &VersionOf<Self>,
    ) -> impl Future<Output = Result<ManifestOf<Self>, Self::Error>> + Send;

    /// Whether `version` was published before `cutoff` — asked per
    /// candidate, so a source answers from whatever it already holds before
    /// fetching more.
    fn release_age(
        &self,
        name: &Self::Name,
        version: &VersionOf<Self>,
        cutoff: SystemTime,
    ) -> impl Future<Output = Result<ReleaseAge, Self::Error>> + Send;

    /// Check the metadata of a version the resolver newly selected (npm: its
    /// registry signatures), or of a locked one whose manifest the lock left
    /// unanchored
    /// ([`LockedManifest::Unanchored`](super::LockedManifest::Unanchored)).
    /// A locked version the lock anchors is not checked again.
    fn verify(
        &self,
        name: &Self::Name,
        version: &VersionOf<Self>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Hold the manifest this source gave for a locked version to the
    /// content hash the lock holds for it
    /// ([`LockedManifest::Anchored`](super::LockedManifest::Anchored)). An
    /// error ends the run: the lock and the source disagree about the same
    /// version's artifact, and the source's is never taken in its place.
    ///
    /// # Errors
    ///
    /// The source's own error for the disagreement.
    fn check_anchor(
        &self,
        name: &Self::Name,
        version: &VersionOf<Self>,
        manifest: &ManifestOf<Self>,
        anchor: &ContentHash,
    ) -> Result<(), Self::Error>;
}

/// A pattern over names: the resolver only asks whether one matches.
///
/// **Object-safe**: one `&self` method; the source's pattern type
/// implements it.
pub trait NamePattern<N> {
    /// Whether `name` matches this pattern.
    fn matches(&self, name: &N) -> bool;
}

/// A name's published versions, and the one its maintainers promote.
#[derive(Debug, Clone)]
pub struct VersionList<S: VersionScheme> {
    /// Every published version, in any order.
    pub versions: Vec<PublishedVersion<S>>,
    /// The version the maintainers promote (npm: `dist-tags.latest`), or
    /// `None` for a scheme without one. The candidate order prefers versions
    /// at or below it.
    pub promoted: Option<S::Version>,
}

/// One published version, with what the candidate order reads about it.
#[derive(Debug, Clone)]
pub struct PublishedVersion<S: VersionScheme> {
    /// The version.
    pub version: S::Version,
    /// Marked deprecated by its maintainers: ranked after the versions that
    /// aren't, inside the same side of the promoted version.
    pub deprecated: bool,
    /// Why the version can be seen but never selected; `None` when usable.
    /// Kept so a refusal can say a matching version exists but is unusable.
    pub unusable: Option<Unusable>,
}

/// Why a published version can be seen but never selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unusable {
    /// No integrity the installer can check its artifact against (npm: no
    /// sha512).
    NoIntegrity,
    /// Its artifact's location is refused (npm: a tarball URL the
    /// resolved-URL policy refuses).
    ArtifactRefused {
        /// Why, as a reason fragment.
        detail: String,
    },
}

impl<S: VersionScheme> PublishedVersion<S> {
    /// A usable, non-deprecated version: the default for a scheme without
    /// deprecation.
    pub const fn new(version: S::Version) -> Self {
        Self {
            version,
            deprecated: false,
            unusable: None,
        }
    }
}

/// A version's age against the cooldown's cutoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseAge {
    /// Published before the cutoff: old enough to select.
    Older,
    /// Published at or after the cutoff.
    Younger {
        /// When it was published.
        published: SystemTime,
    },
    /// The source knows no publish time for it. Never a new selection: the
    /// cooldown fails closed.
    Unknown,
}
