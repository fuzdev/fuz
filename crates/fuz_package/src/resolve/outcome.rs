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
