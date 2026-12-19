//! What a resolve reports besides the graph: refusals, notes, and the
//! error type.
//!
//! All of it is data. The bridge renders each kind with its own texts and
//! exit codes; nothing here prints, and [`ResolveError`] has no `Display`
//! for the same reason.

use std::collections::BTreeMap;
use std::time::SystemTime;

use super::model::{DepClass, DropReason, InstanceId, Requirement, Requirer, Strictness};
use super::scheme::{Slot, VersionScheme};
use super::source::Unusable;
use crate::place::PlacementViolation;

/// A version that matches a range but can't be selected.
#[derive(Debug, Clone)]
pub struct UnusableVersion<S: VersionScheme> {
    /// The version.
    pub version: S::Version,
    /// Why, as the source gave it.
    pub reason: Unusable,
}

/// One requirement in a conflict, with the version its range alone would
/// select: which line it needs.
#[derive(Debug, Clone)]
pub struct RangeNeed<S: VersionScheme, N> {
    /// The requirement.
    pub requirement: Requirement<S, N>,
    /// Its own preferred pick, in the candidate order.
    pub pick: S::Version,
    /// The pick's line.
    pub line: S::Line,
}

/// A candidate the cooldown held back.
#[derive(Debug, Clone)]
pub struct HeldBack<S: VersionScheme> {
    /// The version.
    pub version: S::Version,
    /// When it was published; `None` when the source knows no time (held
    /// back for good: the cooldown fails closed).
    pub published: Option<SystemTime>,
    /// When it leaves the window; `None` with no publish time.
    pub qualifies_at: Option<SystemTime>,
}

/// A name whose selection kept changing in a resolve that didn't settle.
#[derive(Debug, Clone)]
pub struct Changing<S: VersionScheme, N> {
    /// The package.
    pub name: N,
    /// The versions it moved between, in version order.
    pub versions: Vec<S::Version>,
}

/// An optional dependency the resolver dropped.
#[derive(Debug, Clone)]
pub enum Dropped<S: VersionScheme, N> {
    /// A validly named one.
    Named {
        /// The package.
        name: N,
        /// Why.
        reason: DropReason<S>,
    },
    /// One whose name the source refused.
    BadName {
        /// The key as written.
        raw: String,
        /// Why the name is refused.
        reason: String,
    },
}

/// Why a resolve refused, one entry per problem.
#[derive(Debug, Clone)]
pub enum ResolveRefusal<S: VersionScheme, N> {
    /// No usable published version satisfies a requirement.
    RangeUnsatisfiable {
        /// The package.
        name: N,
        /// The requirement.
        requirement: Requirement<S, N>,
        /// The newest usable published version (`None` when none is
        /// usable), so it never names a version `unusable` lists.
        newest: Option<S::Version>,
        /// Versions that match but can't be selected.
        unusable: Vec<UnusableVersion<S>>,
    },
    /// A spec that is no valid range.
    RangeInvalid {
        /// The package.
        name: N,
        /// Who declared it.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// The spec as written.
        spec: String,
        /// Why, as a reason fragment.
        reason: String,
        /// Whether the ecosystem's installer refuses it too.
        strictness: Strictness,
    },
    /// A dependency name the source's grammar refuses.
    NameInvalid {
        /// The key as written.
        raw: String,
        /// Who declared it.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// Why, as a reason fragment.
        reason: String,
    },
    /// A spec that is not a registry spec.
    NotRegistrySpec {
        /// The package.
        name: N,
        /// Who declared it.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// The spec as written.
        spec: String,
    },
    /// A tag spec, which names no fixed version.
    TagSpec {
        /// The package.
        name: N,
        /// Who declared it.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// The tag as written.
        tag: String,
    },
    /// The requirements need more lines than the policy allows.
    LineConflict {
        /// The package.
        name: N,
        /// Each requirement with the version its range alone selects.
        needs: Vec<RangeNeed<S, N>>,
        /// The slots the policy allows now (empty without an allowance).
        allowed: Vec<Slot<S>>,
        /// The requirements no slot of `allowed` answers (empty without an
        /// allowance): what a too-narrow allowance must widen for.
        unanswered: Vec<Requirement<S, N>>,
        /// The allowance that would accept the graph, ready to paste.
        entry: Vec<Slot<S>>,
    },
    /// No version on one line satisfies every requirement assigned to it.
    RangeConflict {
        /// The package.
        name: N,
        /// Each requirement with the version its range alone selects.
        needs: Vec<RangeNeed<S, N>>,
        /// The slots the policy allows now (empty without an allowance).
        allowed: Vec<Slot<S>>,
        /// The requirements no slot of `allowed` answers (empty without an
        /// allowance, and for a conflict inside an allowed line).
        unanswered: Vec<Requirement<S, N>>,
        /// The allowance that would accept the graph, ready to paste: the
        /// exact versions.
        entry: Vec<Slot<S>>,
    },
    /// A required peer's range the selection doesn't satisfy.
    PeerConflict {
        /// The package.
        name: N,
        /// The version selected.
        selected: S::Version,
        /// The peer requirement.
        peer: Requirement<S, N>,
        /// The other requirements the selection answers.
        others: Vec<Requirement<S, N>>,
    },
    /// A peer to a name with several selected slots, or a required peer
    /// another allowed slot would satisfy: which instance it shares would
    /// need a context per requirer.
    PeerNeedsContext {
        /// The package.
        name: N,
        /// The peer requirement.
        peer: Requirement<S, N>,
        /// The selected instances it meets: every selected one for a
        /// required peer (the one selected, when only the allowance offers
        /// another slot); the satisfying ones for an optional peer.
        candidates: Vec<InstanceId<S, N>>,
    },
    /// Every candidate of the first tier is inside the cooldown, or has no
    /// publish time.
    Cooldown {
        /// The package.
        name: N,
        /// The requirements the selection had to answer.
        requirements: Vec<Requirement<S, N>>,
        /// The candidates held back, newest first.
        held: Vec<HeldBack<S>>,
    },
    /// The selections never settled.
    Unsettled {
        /// The names that kept changing.
        changing: Vec<Changing<S, N>>,
    },
    /// An optional peer the selection doesn't satisfy, to a name the graph
    /// puts where the peer's requirer reaches it: no `node_modules` tree
    /// holds the graph (a requirer must reach no copy of such a name).
    OptionalPeerExposed {
        /// The package.
        name: N,
        /// The optional peer.
        peer: Requirement<S, N>,
        /// The instance the requirer would reach.
        exposed: InstanceId<S, N>,
        /// The requirement that puts `exposed` where the requirer sees it:
        /// the root's own edge, or a package's peer (a peer sits beside its
        /// requirer).
        holder: Requirement<S, N>,
        /// Where.
        at: Exposure<S, N>,
    },
    /// Two or more instances of one name that each must sit at the top of
    /// `node_modules`, which holds one: the root's own targets, and their
    /// peers' targets, transitively.
    TopSlotConflict {
        /// The package.
        name: N,
        /// Each instance that must sit there, in version order.
        holders: Vec<TopHolder<S, N>>,
    },
    /// No tree placement builds holds the graph, though no shape above
    /// names why: none may exist, or one placement's rules don't build.
    NoLayout {
        /// The optional peers the selection doesn't satisfy that the
        /// failure involves, each with its name.
        peers: Vec<(N, Requirement<S, N>)>,
        /// The optional peers whose bound copy nothing but optional peers
        /// reaches (npm leaves such a copy out).
        bound: Vec<BoundPeer<S, N>>,
        /// What the placed tree broke.
        violations: Vec<PlacementViolation<S, N>>,
    },
}

/// An optional peer bound to an instance whose copy, where the requirer
/// reaches it, only optional peers reach.
#[derive(Debug, Clone)]
pub struct BoundPeer<S: VersionScheme, N> {
    /// The package.
    pub name: N,
    /// The optional peer.
    pub peer: Requirement<S, N>,
    /// The instance it is bound to.
    pub instance: InstanceId<S, N>,
}

/// Where an unsatisfied optional peer's requirer would reach the name.
#[derive(Debug, Clone)]
pub enum Exposure<S: VersionScheme, N> {
    /// The top of `node_modules`, which every package sees.
    Top {
        /// The package.json dependency whose peers, transitively, put the
        /// holder at the top; `None` when the holder is package.json or
        /// one of its own dependencies.
        through: Option<InstanceId<S, N>>,
    },
    /// Beside one of the requirer's own targets, which it sees.
    Beside {
        /// The target.
        via: InstanceId<S, N>,
        /// The requirer's edge to it: a dependency's class, or a peer's.
        via_class: DepClass,
    },
}

/// One instance a [`ResolveRefusal::TopSlotConflict`] needs at the top.
#[derive(Debug, Clone)]
pub struct TopHolder<S: VersionScheme, N> {
    /// The instance.
    pub instance: InstanceId<S, N>,
    /// The requirement that puts it there: the root's own edge, or a
    /// package's peer.
    pub holder: Requirement<S, N>,
    /// As [`Exposure::Top`]'s `through`.
    pub through: Option<InstanceId<S, N>>,
    /// Every requirer with an edge to the instance that keeps it in the
    /// graph (any but an optional peer's), the root first: what brings
    /// the line in.
    pub bringers: Vec<Requirer<S, N>>,
}

/// What a resolve decided that the user should know.
#[derive(Debug, Clone)]
pub enum ResolveNote<S: VersionScheme, N> {
    /// A deprecated version was selected: nothing better satisfied.
    Deprecated {
        /// The instance.
        instance: InstanceId<S, N>,
    },
    /// A version above the promoted one was selected: nothing at or below
    /// it satisfied.
    AbovePromoted {
        /// The instance.
        instance: InstanceId<S, N>,
        /// The promoted version.
        promoted: S::Version,
    },
    /// Newer candidates were held back by the cooldown.
    CooldownHeldBack {
        /// The instance selected instead.
        instance: InstanceId<S, N>,
        /// The candidates held back, newest first.
        held: Vec<HeldBack<S>>,
    },
    /// An optional dependency was dropped.
    OptionalDropped {
        /// Who declared it.
        requirer: Requirer<S, N>,
        /// What was dropped, and why.
        dropped: Dropped<S, N>,
    },
    /// An allowance the graph didn't need: one version, or none, sufficed.
    UnusedAllowance {
        /// The package.
        name: N,
        /// The allowance's slots.
        slots: Vec<Slot<S>>,
    },
    /// A slot of an allowance otherwise in use that no instance sits in (a
    /// pin a requirer moved off, a line nothing needs any more).
    UnusedSlot {
        /// The package.
        name: N,
        /// The slot.
        slot: Slot<S>,
    },
}

/// The paste-ready allowances a refused resolve collected: name → slots.
pub type AllowanceBlock<S, N> = BTreeMap<N, Vec<Slot<S>>>;

/// A refused resolve: every refusal, the notes so far, and the allowance
/// block that answers the line and range conflicts.
#[derive(Debug, Clone)]
pub struct Refused<S: VersionScheme, N> {
    /// Every refusal, the root's first, then by name.
    pub refusals: Vec<ResolveRefusal<S, N>>,
    /// The notes of the graph as it stood.
    pub notes: Vec<ResolveNote<S, N>>,
    /// One allowance per conflicting name: the whole block a run needs.
    pub allowance: AllowanceBlock<S, N>,
}

/// Why a resolve produced no graph.
///
/// No `Display` and no `Error` impl: every arm is rendered by the bridge,
/// with texts and exit codes of its own.
#[derive(Debug)]
pub enum ResolveError<E, S: VersionScheme, N> {
    /// The source failed, carried through untouched (the first by name, of
    /// the names the settled graph reaches; a verification failure).
    Source(E),
    /// The graph is refused.
    Refused(Box<Refused<S, N>>),
}
