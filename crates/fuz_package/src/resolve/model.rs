//! The resolver's data: dependency edges as a source parses them, the
//! input, and the output graph.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use fuz_crypto::ContentHash;

use crate::entry::{BinCommand, BinTarget};
use crate::platform::{Cpu, Libc, Os, PlatformToken};

use super::policy::Policy;
use super::scheme::VersionScheme;

/// The class of a dependency edge.
///
/// Ordered for the output's per-class maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DepClass {
    /// A dependency the requirer needs installed.
    Prod,
    /// A dependency the requirer can run without: one that can't be
    /// resolved is dropped with a note, not refused (the rules:
    /// [`resolve`](super::resolve)).
    Optional,
    /// A dependency the requirer expects beside it, sharing the one
    /// instance its other requirers get.
    Peer,
    /// A peer that is only bound when something else requires the name.
    OptionalPeer,
    /// A development dependency, read only at the root.
    Dev,
}

/// Whether the ecosystem's own installer refuses an invalid range too.
///
/// It decides an optional dependency's fate: dropped when the installer
/// would drop it, refused when the installer would install it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strictness {
    /// The ecosystem's installer refuses it too.
    Shared,
    /// Only this grammar refuses it: a named difference (npm: rung 4's
    /// `RangeError::is_npm_difference`).
    Stricter,
}

/// What a dependency edge asks for, as the source classified its spec.
#[derive(Debug, Clone)]
pub enum Spec<S: VersionScheme> {
    /// A range over the registry's versions (an exact version is a range
    /// too).
    Range(S::Range),
    /// Not a registry spec (npm: a file, git, a URL, an `npm:` alias).
    NotRegistry {
        /// The spec as written.
        spec: String,
    },
    /// A tag name (npm: a dist-tag such as `next`), which names no fixed
    /// version.
    Tag {
        /// The tag as written.
        tag: String,
    },
    /// A spec that is no valid range.
    Invalid {
        /// The spec as written.
        spec: String,
        /// Why, as a reason fragment.
        reason: String,
        /// Whether the ecosystem's installer refuses it too.
        strictness: Strictness,
    },
}

/// One dependency of a manifest (or of the root).
#[derive(Debug, Clone)]
pub enum Dependency<S: VersionScheme, N> {
    /// An edge to a validly named package.
    Edge {
        /// The package required.
        name: N,
        /// The edge's class.
        class: DepClass,
        /// What it asks for.
        spec: Spec<S>,
    },
    /// An edge whose name the source's grammar refuses. Nothing is built
    /// from the name, so it never reaches a request or a path.
    BadName {
        /// The key as written.
        raw: String,
        /// The edge's class.
        class: DepClass,
        /// Why the name is refused, as a reason fragment.
        reason: String,
    },
}

impl<S: VersionScheme, N> Dependency<S, N> {
    /// The edge's class.
    pub const fn class(&self) -> DepClass {
        match self {
            Self::Edge { class, .. } | Self::BadName { class, .. } => *class,
        }
    }
}

/// A manifest's platform axes, as the installer's own types: the graph
/// keeps every platform's packages, and placement filters by host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformAxes {
    /// The `os` axis; empty is no filter.
    pub os: Vec<PlatformToken<Os>>,
    /// The `cpu` axis; empty is no filter.
    pub cpu: Vec<PlatformToken<Cpu>>,
    /// The `libc` axis; empty is no filter.
    pub libc: Vec<PlatformToken<Libc>>,
}

/// One version's manifest, as a source parses it.
#[derive(Debug, Clone)]
pub struct Manifest<S: VersionScheme, N, X> {
    /// Its dependencies: every class but dev, which only the root's carry.
    /// One edge per name and class.
    pub deps: Vec<Dependency<S, N>>,
    /// Its platform axes.
    pub platform: PlatformAxes,
    /// Its bins, for placement.
    pub bins: BTreeMap<BinCommand, BinTarget>,
    /// What the source carries that the core never reads.
    pub extra: X,
}

/// One selected version of a package: what a lock keys an instance by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstanceId<S: VersionScheme, N> {
    /// The package.
    pub name: N,
    /// The version.
    pub version: S::Version,
}

impl<S: VersionScheme, N: fmt::Display> fmt::Display for InstanceId<S, N> {
    /// `name@version`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.version)
    }
}

/// Who requires a package: the root project, or a selected instance.
///
/// The root orders first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Requirer<S: VersionScheme, N> {
    /// The root project.
    Root,
    /// A selected instance.
    Instance(InstanceId<S, N>),
}

/// One requirer's range on a package, as refusal data reports it.
#[derive(Debug, Clone)]
pub struct Requirement<S: VersionScheme, N> {
    /// Who requires it.
    pub requirer: Requirer<S, N>,
    /// The edge's class.
    pub class: DepClass,
    /// The range.
    pub range: S::Range,
}

/// Where a selected instance came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The preference kept it: no version listing and no cooldown, and no
    /// verification unless the lock left its manifest unanchored
    /// ([`LockedManifest::Unanchored`]).
    Locked,
    /// Newly selected from the source's versions, past the cooldown and
    /// verified.
    New,
}

/// Why an edge has no instance.
#[derive(Debug, Clone)]
pub enum Absence<S: VersionScheme, N> {
    /// An optional peer to a name nothing else requires: never resolved.
    NotRequired,
    /// An optional peer the selection doesn't satisfy. Names the selected
    /// instances, so placement can keep them out of the requirer's reach.
    Unsatisfied {
        /// The name's selected instances.
        selected: Vec<InstanceId<S, N>>,
    },
    /// An optional dependency that could not be resolved, dropped.
    Dropped(DropReason<S>),
}

/// Why an optional dependency was dropped.
#[derive(Debug, Clone)]
pub enum DropReason<S: VersionScheme> {
    /// Its spec is not a registry spec.
    NotRegistry {
        /// The spec as written.
        spec: String,
    },
    /// Its range is invalid, and the ecosystem's installer refuses it too.
    InvalidRange {
        /// The spec as written.
        spec: String,
        /// Why, as a reason fragment.
        reason: String,
    },
    /// No usable published version satisfies its range.
    NoVersion {
        /// The range.
        range: S::Range,
    },
}

/// Where an edge leads.
#[derive(Debug, Clone)]
pub enum EdgeTarget<S: VersionScheme, N> {
    /// A selected instance.
    Instance(InstanceId<S, N>),
    /// No instance, and why.
    Absent(Absence<S, N>),
}

/// An edge of the output graph: the spec as declared, and its target.
#[derive(Debug, Clone)]
pub struct ResolvedEdge<S: VersionScheme, N> {
    /// The spec the requirer declared.
    pub spec: Spec<S>,
    /// Where it leads.
    pub target: EdgeTarget<S, N>,
}

/// Edges by class, then by name.
pub type EdgeMap<S, N> = BTreeMap<DepClass, BTreeMap<N, ResolvedEdge<S, N>>>;

/// One instance of the output graph.
#[derive(Debug, Clone)]
pub struct Instance<S: VersionScheme, N, X> {
    /// Kept from the preference, or newly selected.
    pub origin: Origin,
    /// Its manifest.
    pub manifest: Arc<Manifest<S, N, X>>,
    /// Its edges (dev excluded). A dependency whose name the source refused
    /// has no edge: it is only ever dropped (an optional class) or refused.
    pub edges: EdgeMap<S, N>,
}

/// A settled graph.
#[derive(Debug, Clone)]
pub struct Resolution<S: VersionScheme, N, X> {
    /// The root's edges, by class.
    pub root: EdgeMap<S, N>,
    /// Every instance reachable from the root, keyed `name@version`.
    pub instances: BTreeMap<InstanceId<S, N>, Instance<S, N, X>>,
    /// What the run decided that the user should know (deprecated or
    /// above-promoted picks, cooldown hold-backs, dropped optional
    /// dependencies, unused allowances).
    pub notes: Vec<super::ResolveNote<S, N>>,
}

/// A version the previous lock holds, with what the lock says of it.
#[derive(Debug, Clone)]
pub struct LockedVersion<S: VersionScheme, N, X> {
    /// The version.
    pub version: S::Version,
    /// Its manifest, or what anchors the one the source gives.
    pub manifest: LockedManifest<S, N, X>,
}

/// What the previous lock holds of a locked version beyond the version.
///
/// Keeping a version never lists it or holds it to the cooldown. Whether
/// it is verified turns on what anchors the manifest: the lock's own
/// bytes, a content hash the lock holds the source's manifest to, or
/// nothing, which makes the source's `name@version` and its hash a new
/// fact like a new selection's.
#[derive(Debug, Clone)]
pub enum LockedManifest<S: VersionScheme, N, X> {
    /// The lock carries the manifest: keeping the version needs no source
    /// call, and the lock is its anchor, so it is not verified.
    Held(Arc<Manifest<S, N, X>>),
    /// The lock carries the artifact's content hash (npm: its sha512
    /// integrity) but no manifest: the source's manifest is taken and held
    /// to the hash
    /// ([`MetadataSource::check_anchor`](super::MetadataSource::check_anchor)),
    /// which makes it anchored, so it is not verified.
    Anchored(ContentHash),
    /// The lock pins the version and nothing else: the source's manifest is
    /// taken and verified like a new selection's.
    Unanchored,
}

impl<S: VersionScheme, N, X> LockedManifest<S, N, X> {
    /// The manifest the lock carries, if it carries one.
    #[must_use]
    pub const fn held(&self) -> Option<&Arc<Manifest<S, N, X>>> {
        match self {
            Self::Held(manifest) => Some(manifest),
            Self::Anchored(_) | Self::Unanchored => None,
        }
    }
}

/// The previous lock's versions: name → every version it holds (several
/// for a name with allowed slots).
pub type Preference<S, N, X> = BTreeMap<N, Vec<LockedVersion<S, N, X>>>;

/// The previous lock's slot per edge, for names with several instances.
///
/// Name → requirer → the slot its edge took. One edge, so one slot, per
/// requirer per name is assumed (a requirer's classes for one name fold
/// into one edge); a second is not representable.
pub type Routes<S, N> = BTreeMap<N, BTreeMap<Requirer<S, N>, super::scheme::Slot<S>>>;

/// What a resolve reads besides the source.
#[derive(Debug, Clone)]
pub struct ResolveInput<S: VersionScheme, N, X, P> {
    /// The root project's dependencies, every class (dev included).
    pub root: Vec<Dependency<S, N>>,
    /// The project's policy.
    pub policy: Policy<S, N, P>,
    /// The previous lock's versions.
    pub preference: Preference<S, N, X>,
    /// The previous lock's slot per edge to a name with several instances.
    /// Keeping the lock's versions sends each such requirement back to its
    /// slot while that slot's kept version satisfies it, so an edge two
    /// slots could answer keeps the target the lock gave it: a fresh
    /// selection routes it by the candidate order, which reads what a
    /// lock doesn't hold (deprecation, the promoted version). Empty for a
    /// lock with no slots (`package-lock.json`).
    pub routes: Routes<S, N>,
    /// Names whose preference is ignored: re-selected from the source.
    pub unlock: BTreeSet<N>,
    /// The time the cooldown counts back from.
    pub now: SystemTime,
}
