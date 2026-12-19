//! The resolver core: a fixpoint over the names the root reaches, selecting
//! one version per name (or one per allowed slot) from the source's
//! metadata. The rules are the module doc's (`resolve`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::SystemTime;

use futures::StreamExt as _;

use super::model::{
    Absence, DepClass, Dependency, DropReason, EdgeMap, EdgeTarget, Instance, InstanceId,
    LockedManifest, Origin, Requirement, Requirer, Resolution, ResolvedEdge, Spec, Strictness,
};
use super::outcome::{
    Changing, Dropped, HeldBack, RangeNeed, Refused, ResolveError, ResolveNote, ResolveRefusal,
    UnusableVersion,
};
use super::scheme::{Slot, VersionScheme};
use super::source::{ManifestOf, MetadataSource, ReleaseAge, VersionList, VersionOf};
use super::{ResolutionOf, ResolveErrorOf, ResolveInputOf};
use crate::place::placement_refusals;

/// The most rounds a resolve runs before refusing as unsettled.
///
/// A round re-selects the names whose requirements changed in the one
/// before, so a settling graph needs about its depth plus one. A graph
/// still changing past the cap is taken as oscillating in a way the
/// repeated-state check missed; a dependency chain deeper than the cap
/// refuses the same way.
pub const MAX_RESOLVE_ROUNDS: usize = 128;

/// The default bound on a round's concurrent metadata reads.
pub const DEFAULT_RESOLVE_CONCURRENCY: usize = 16;

/// How many rounds an unsettled refusal looks back over when the round cap,
/// not a repeated state, stopped the run.
const UNSETTLED_WINDOW: usize = 8;

type Sc<M> = <M as MetadataSource>::Scheme;
type Nm<M> = <M as MetadataSource>::Name;
type Ex<M> = <M as MetadataSource>::Extra;
type Ver<M> = VersionOf<M>;
type Rng<M> = <Sc<M> as VersionScheme>::Range;
type Id<M> = InstanceId<Sc<M>, Nm<M>>;
type Req<M> = Requirer<Sc<M>, Nm<M>>;
type Key<M> = (Req<M>, DepClass);
type Man<M> = Arc<ManifestOf<M>>;
type Refusal<M> = ResolveRefusal<Sc<M>, Nm<M>>;
type Note<M> = ResolveNote<Sc<M>, Nm<M>>;
type Target<M> = EdgeTarget<Sc<M>, Nm<M>>;
type SpecOf<M> = Spec<Sc<M>>;
type SlotOf<M> = Slot<Sc<M>>;
/// One requirement under selection: its key and its range.
type Ranged<'a, M> = (&'a Key<M>, &'a Rng<M>);
/// A selection: version → origin and manifest.
type Chosen<M> = BTreeMap<Ver<M>, (Origin, Man<M>)>;
/// The state a fingerprint compares: every name's versions, each with
/// whether it carries the lock's manifest, and the dirty set.
type Fingerprint<M> = (Vec<(Nm<M>, Vec<(Ver<M>, bool)>)>, Vec<Nm<M>>);

/// Resolve `input` against `source`, reading at most `concurrency`
/// names' metadata at once.
///
/// **Seed and settle.** The root's edges (every class) seed the
/// requirements; then rounds re-select the names whose requirements
/// changed, in name order, each against the state as of the round's start,
/// with every edge a new selection adds or an old one retracts applied at
/// the round's end. An instance's edges derive from its version and its
/// manifest, so a version kept with another manifest (picked fresh with the
/// source's, then kept from the lock with the lock's) retracts its edges
/// and adds the new manifest's. A name's refusals, notes, and source error
/// are its state as of its last evaluation, read only once the graph
/// settles and only for names the root still reaches, so a refusal or
/// error caused by a selection later undone is never reported. A repeated
/// state (the selections, each with whether it carries the lock's
/// manifest, and the names left to re-select) or [`MAX_RESOLVE_ROUNDS`]
/// refuses as [`ResolveRefusal::Unsettled`]. Once settled, instances the
/// root no longer reaches (a cycle keeping itself alive) are dropped and
/// their edges retracted, and the rounds resume if that changed anything;
/// an optional peer's edge reaches nothing here, since it binds only to a
/// name something else requires.
/// Metadata reads run concurrently and apply in name order, so the output
/// doesn't depend on their timing.
///
/// **Prefer locked.** A name not in `unlock` keeps the highest preferred
/// version that satisfies its requirements (with its optional peers'
/// ranges when one does), or per allowed slot the highest preferred version
/// in each slot (each requirement in the slot its lock edge took, while
/// that slot answers it: `routes`), with no version listing or cooldown;
/// it costs a manifest read only when the preference carries none. An
/// optional dependency no kept version satisfies lists the name, and once
/// it is dropped for no published version the kept versions answer the
/// rest. A kept version is verified
/// only when the lock left its manifest unanchored, and one the lock
/// anchors by hash is held to it. So a name whose lock still answers is
/// never listed.
///
/// **The candidate order.** Usable versions at or below the promoted one
/// and not deprecated, then at or below and deprecated, then above it, then
/// above and deprecated; newest first inside a tier; with no promoted
/// version every version is at or below. A selection takes the first tier
/// with a satisfying version. The cooldown (a name its exemptions don't
/// cover, asked per candidate against `now` minus the window) skips a
/// younger candidate or one with no publish time inside that tier, and
/// refuses ([`ResolveRefusal::Cooldown`]) rather than fall to a later
/// tier. A deprecated pick, one above the promoted version, and one the
/// cooldown moved each leave a note.
///
/// **One version per name.** The selection satisfies every requirement at
/// once. When none does, each requirement's own pick (the same order, no
/// cooldown) names the line it needs: two or more lines refuse as
/// [`ResolveRefusal::LineConflict`], one line as
/// [`ResolveRefusal::RangeConflict`], each with the allowance that accepts
/// the graph (exact versions, the requirements' own picks, for a conflict
/// inside a line). With an allowance, each requirement goes to the slot of
/// its own pick among the slots' candidates, and each slot selects for its
/// requirements; an allowance too narrow refuses with a widened entry that
/// keeps only the slots some requirement uses. An allowance a single
/// version made unnecessary is a note, and so is a slot no instance uses in
/// one otherwise in use. After a conflict the resolve goes on as if the
/// entry were allowed, so one run collects the whole allowance block; it
/// still refuses.
///
/// **Peers.** A required peer is a requirement, except that one the
/// selection doesn't satisfy is a [`ResolveRefusal::PeerConflict`] (no
/// allowance), and one to a name with several selected slots, or whose
/// allowance has another slot that would satisfy it, needs a context the
/// graph doesn't model ([`ResolveRefusal::PeerNeedsContext`]).
/// An optional peer to a name nothing else requires is never resolved,
/// whatever its spec. Otherwise its range is soft: selected with when some
/// version satisfies it too and passes the cooldown, dropped for the name
/// otherwise (a soft range never refuses on its own); an optional peer the
/// selection misses is absent, naming the selected instances. To a name
/// with several slots, it binds to the one slot that satisfies it, is
/// absent when none does, and refuses when several do.
///
/// **Optional dependencies** are dropped with a note for a spec the
/// ecosystem's installer would drop too (not a registry spec, a range it
/// also refuses), a refused name, or no usable version satisfying them; a
/// conflict with other requirers, the cooldown, a range only this grammar
/// refuses ([`Strictness::Stricter`]), and a tag spec refuse. The root's
/// own dependencies are never optional in that sense: at the root a refused
/// name and every spec but a range refuse, whatever the class; only an
/// optional dependency no usable version satisfies is dropped there.
///
/// **Then** the settled graph is held to its `node_modules` tree
/// ([`placement_refusals`]): a graph no tree placement builds holds is
/// refused, with no allowance (another line only moves the conflict to the
/// top of `node_modules`), before anything is verified.
///
/// **Then** every reachable new instance is verified, in name order.
///
/// # Errors
///
/// [`ResolveError::Source`] with the source's error: first an anchor
/// mismatch (a kept version whose manifest the source gave with another
/// content hash than the lock's), the first by name, whether or not the
/// settled graph still reaches it; then the first by name of the failures
/// the settled graph reaches, or a verification failure (a new instance is
/// never replaced by an older version when its check fails). [`ResolveError::Refused`] with every refusal of the settled
/// graph, its notes, and the allowance block its conflicts need; or, with
/// no other refusal, its placement refusals and notes.
pub async fn resolve<M: MetadataSource>(
    source: &M,
    input: &ResolveInputOf<M>,
    concurrency: usize,
) -> Result<ResolutionOf<M>, ResolveErrorOf<M>> {
    settle(source, input, concurrency, Placement::Checked).await
}

/// The graph [`resolve`]'s placement refusals judge: settled, and returned
/// whatever its `node_modules` tree, before the new instances are verified
/// (a refusal comes first). For the tests that hold those refusals to an
/// exhaustive search over the graph they refuse.
#[cfg(test)]
pub async fn resolve_unplaced<M: MetadataSource>(
    source: &M,
    input: &ResolveInputOf<M>,
    concurrency: usize,
) -> Result<ResolutionOf<M>, ResolveErrorOf<M>> {
    settle(source, input, concurrency, Placement::Unchecked).await
}

/// Whether a settled graph is held to [`placement_refusals`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement {
    Checked,
    #[cfg(test)]
    Unchecked,
}

async fn settle<M: MetadataSource>(
    source: &M,
    input: &ResolveInputOf<M>,
    concurrency: usize,
    placement: Placement,
) -> Result<ResolutionOf<M>, ResolveErrorOf<M>> {
    let mut run = Run::<M>::new(input);
    run.add_requirer(&Requirer::Root, &input.root, true);
    let concurrency = concurrency.max(1);
    let mut rounds = 0;
    let mut seen: BTreeMap<Fingerprint<M>, usize> = BTreeMap::new();
    let mut history: Vec<BTreeMap<Nm<M>, Vec<Ver<M>>>> = Vec::new();
    loop {
        while !run.dirty.is_empty() {
            rounds += 1;
            if rounds > MAX_RESOLVE_ROUNDS {
                if let Some(error) = run.anchor_error() {
                    return Err(ResolveError::Source(error));
                }
                let start = history.len().saturating_sub(UNSETTLED_WINDOW);
                return Err(unsettled::<M>(&history[start..]));
            }
            run.round(source, concurrency).await;
            let fingerprint = run.fingerprint();
            history.push(run.versions_by_name());
            if let Some(&start) = seen.get(&fingerprint) {
                if let Some(error) = run.anchor_error() {
                    return Err(ResolveError::Source(error));
                }
                return Err(unsettled::<M>(&history[start..]));
            }
            seen.insert(fingerprint, history.len() - 1);
        }
        if !run.sweep() {
            break;
        }
    }
    run.finish(source, concurrency, placement).await
}

/// One name's candidates, in the candidate order.
#[derive(Debug)]
struct Candidates<S: VersionScheme> {
    /// The usable versions: by tier, newest first inside a tier.
    ordered: Vec<(S::Version, Tier)>,
    /// The versions that can be seen but not selected, newest first.
    unusable: Vec<UnusableVersion<S>>,
    /// The newest usable published version.
    newest: Option<S::Version>,
    /// The promoted version.
    promoted: Option<S::Version>,
}

/// A candidate's tier: at or below the promoted version first, deprecated
/// after the rest on each side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    AtOrBelow,
    AtOrBelowDeprecated,
    Above,
    AboveDeprecated,
}

impl Tier {
    const fn is_deprecated(self) -> bool {
        matches!(self, Self::AtOrBelowDeprecated | Self::AboveDeprecated)
    }

    const fn is_above(self) -> bool {
        matches!(self, Self::Above | Self::AboveDeprecated)
    }
}

impl<S: VersionScheme> Candidates<S> {
    fn new(list: VersionList<S>) -> Self {
        let mut versions = list.versions;
        versions.sort_by(|a, b| b.version.cmp(&a.version));
        versions.dedup_by(|a, b| a.version == b.version);
        let newest = versions
            .iter()
            .find(|v| v.unusable.is_none())
            .map(|v| v.version.clone());
        let promoted = list.promoted;
        let mut ordered = Vec::new();
        let mut unusable = Vec::new();
        for v in versions {
            if let Some(reason) = v.unusable {
                unusable.push(UnusableVersion {
                    version: v.version,
                    reason,
                });
                continue;
            }
            let above = promoted.as_ref().is_some_and(|p| v.version > *p);
            let tier = match (above, v.deprecated) {
                (false, false) => Tier::AtOrBelow,
                (false, true) => Tier::AtOrBelowDeprecated,
                (true, false) => Tier::Above,
                (true, true) => Tier::AboveDeprecated,
            };
            ordered.push((v.version, tier));
        }
        // Stable: newest first inside each tier.
        ordered.sort_by_key(|&(_, tier)| tier);
        Self {
            ordered,
            unusable,
            newest,
            promoted,
        }
    }

    /// The satisfying candidates of the first tier that has any.
    fn first_tier<'a>(
        &'a self,
        ranges: &[&S::Range],
        within: Option<&Slot<S>>,
    ) -> Vec<&'a (S::Version, Tier)> {
        let mut satisfying = self.ordered.iter().filter(|(v, _)| {
            within.is_none_or(|slot| slot.contains(v)) && ranges.iter().all(|r| S::satisfies(r, v))
        });
        let Some(first) = satisfying.next() else {
            return Vec::new();
        };
        let tier = first.1;
        std::iter::once(first)
            .chain(satisfying.take_while(|(_, t)| *t == tier))
            .collect()
    }

    /// The version `range` alone selects, ignoring the cooldown, among the
    /// candidates in `within` when given.
    fn own_pick(&self, range: &S::Range, within: Option<&[Slot<S>]>) -> Option<&S::Version> {
        self.ordered.iter().map(|(v, _)| v).find(|v| {
            within.is_none_or(|slots| slots.iter().any(|s| s.contains(v))) && S::satisfies(range, v)
        })
    }

    fn satisfiable(&self, range: &S::Range) -> bool {
        self.own_pick(range, None).is_some()
    }

    fn tier_of(&self, version: &S::Version) -> Option<Tier> {
        self.ordered
            .iter()
            .find(|(v, _)| v == version)
            .map(|&(_, t)| t)
    }
}

/// What the round reads: the source, the input, and the memo as of the
/// round's start.
struct Ctx<'a, M: MetadataSource> {
    source: &'a M,
    input: &'a ResolveInputOf<M>,
    cutoff: Option<SystemTime>,
    versions: &'a BTreeMap<Nm<M>, Arc<Candidates<Sc<M>>>>,
    manifests: &'a BTreeMap<Id<M>, Man<M>>,
    ages: &'a BTreeMap<Id<M>, ReleaseAge>,
}

/// One name's evaluation: its selection, where each requirement leads, and
/// its refusals, notes, and source error — the name's state until its next
/// evaluation — plus what it read.
struct Evaluation<M: MetadataSource> {
    chosen: Chosen<M>,
    state: NameState<M>,
    versions: Option<Arc<Candidates<Sc<M>>>>,
    ages: Vec<(Ver<M>, ReleaseAge)>,
    /// A kept version's manifest the source gave with another content hash
    /// than the lock's: not the name's state but the run's (`Run::anchors`).
    anchor: Option<M::Error>,
}

/// A name's state as of its last evaluation.
struct NameState<M: MetadataSource> {
    targets: BTreeMap<Key<M>, Target<M>>,
    refusals: Vec<Refusal<M>>,
    notes: Vec<Note<M>>,
    allowance: Option<Vec<SlotOf<M>>>,
    error: Option<M::Error>,
}

impl<M: MetadataSource> Default for NameState<M> {
    fn default() -> Self {
        Self {
            targets: BTreeMap::new(),
            refusals: Vec::new(),
            notes: Vec::new(),
            allowance: None,
            error: None,
        }
    }
}

/// What a requirer (the root, or a selected instance) contributes: the
/// names it requires, the edges it decided alone (optional dependencies
/// dropped for their spec), and the refusals and notes of its own edges.
struct RequirerState<M: MetadataSource> {
    contributions: Vec<(Nm<M>, DepClass)>,
    local: BTreeMap<(Nm<M>, DepClass), Target<M>>,
    refusals: Vec<Refusal<M>>,
    notes: Vec<Note<M>>,
}

/// A selection in the making: versions with their origins, and which
/// version each requirement is bound to. `peers` are required peers bound
/// once the versions are known.
struct Choice<'a, M: MetadataSource> {
    picks: BTreeMap<Ver<M>, Origin>,
    assigned: Vec<(&'a Key<M>, Ver<M>)>,
    peers: Vec<Ranged<'a, M>>,
    /// The requirements a peer conflict names beside the peer.
    others: Vec<Ranged<'a, M>>,
}

impl<'a, M: MetadataSource> Choice<'a, M> {
    fn single(version: Ver<M>, origin: Origin, keys: &[Ranged<'a, M>]) -> Self {
        Self {
            assigned: keys.iter().map(|(k, _)| (*k, version.clone())).collect(),
            picks: BTreeMap::from([(version, origin)]),
            peers: Vec::new(),
            others: Vec::new(),
        }
    }
}

/// The outcome of picking one version.
enum Pick<M: MetadataSource> {
    Got(Ver<M>),
    /// Every candidate of the first tier is held back: the refusal, for the
    /// caller to report or, for a soft attempt, set aside.
    Held(Refusal<M>),
    /// A source error, recorded in the evaluation.
    Failed,
    /// Nothing satisfies.
    Unsatisfiable,
}

/// The fixpoint's state.
struct Run<'a, M: MetadataSource> {
    input: &'a ResolveInputOf<M>,
    cutoff: Option<SystemTime>,
    reqs: BTreeMap<Nm<M>, BTreeMap<Key<M>, SpecOf<M>>>,
    selected: BTreeMap<Nm<M>, Chosen<M>>,
    names: BTreeMap<Nm<M>, NameState<M>>,
    requirers: BTreeMap<Req<M>, RequirerState<M>>,
    dirty: BTreeSet<Nm<M>>,
    versions: BTreeMap<Nm<M>, Arc<Candidates<Sc<M>>>>,
    /// Manifests the source gave, by instance: never one the lock carries.
    manifests: BTreeMap<Id<M>, Man<M>>,
    ages: BTreeMap<Id<M>, ReleaseAge>,
    /// The first anchor mismatch per name, kept whatever later rounds
    /// select: the lock and the source disagreed about one version's
    /// artifact, which no later selection undoes.
    anchors: BTreeMap<Nm<M>, M::Error>,
}

/// What the root reaches: requirers' instances, and every name a reached
/// requirer requires.
struct Reach<M: MetadataSource> {
    instances: BTreeSet<Id<M>>,
    names: BTreeSet<Nm<M>>,
}

impl<'a, M: MetadataSource> Run<'a, M> {
    fn new(input: &'a ResolveInputOf<M>) -> Self {
        Self {
            input,
            cutoff: input.policy.cooldown().cutoff(input.now),
            reqs: BTreeMap::new(),
            selected: BTreeMap::new(),
            names: BTreeMap::new(),
            requirers: BTreeMap::new(),
            dirty: BTreeSet::new(),
            versions: BTreeMap::new(),
            manifests: BTreeMap::new(),
            ages: BTreeMap::new(),
            anchors: BTreeMap::new(),
        }
    }

    /// The first anchor mismatch by name, if any: it ends the run before
    /// anything else is read.
    fn anchor_error(&mut self) -> Option<M::Error> {
        self.anchors.pop_first().map(|(_, e)| e)
    }

    /// Evaluate the dirty names against the state as of now, concurrently,
    /// then apply every result in name order: edge additions and
    /// retractions land after every evaluation has read the state.
    async fn round(&mut self, source: &M, concurrency: usize) {
        let frontier = std::mem::take(&mut self.dirty);
        let none = BTreeMap::new();
        let empty = &none;
        let results: BTreeMap<Nm<M>, Evaluation<M>> = {
            let ctx = Ctx {
                source,
                input: self.input,
                cutoff: self.cutoff,
                versions: &self.versions,
                manifests: &self.manifests,
                ages: &self.ages,
            };
            let reqs = &self.reqs;
            let ctx = &ctx;
            futures::stream::iter(frontier.iter().map(|name| async move {
                let evaluation = evaluate(ctx, name, reqs.get(name).unwrap_or(empty)).await;
                (name.clone(), evaluation)
            }))
            .buffer_unordered(concurrency)
            .collect()
            .await
        };
        for (name, evaluation) in results {
            self.apply(name, evaluation);
        }
    }

    fn apply(&mut self, name: Nm<M>, evaluation: Evaluation<M>) {
        let Evaluation {
            chosen,
            state,
            versions,
            ages,
            anchor,
        } = evaluation;
        if let Some(e) = anchor {
            self.anchors.entry(name.clone()).or_insert(e);
        }
        if let Some(versions) = versions {
            self.versions.insert(name.clone(), versions);
        }
        for (version, age) in ages {
            self.ages.insert(id::<M>(&name, &version), age);
        }
        // An instance's requirements derive from its version and its
        // manifest: a version kept with another manifest than last round's
        // (a fresh pick's source manifest, then the lock's held one) is
        // retracted and recorded again. Manifests compare by identity: each
        // load yields one `Arc` per version and provenance (the lock's own,
        // or the source's, memoized at its first apply), so a different
        // `Arc` is a different manifest.
        let old = self.selected.remove(&name).unwrap_or_default();
        let same = |version: &Ver<M>, manifest: &Man<M>| {
            old.get(version)
                .is_some_and(|(_, was)| Arc::ptr_eq(was, manifest))
        };
        for (version, (_, was)) in &old {
            if !chosen
                .get(version)
                .is_some_and(|(_, manifest)| Arc::ptr_eq(was, manifest))
            {
                self.remove_requirer(&Requirer::Instance(id::<M>(&name, version)));
            }
        }
        for (version, (origin, manifest)) in &chosen {
            let instance = id::<M>(&name, version);
            if lock_held::<M>(self.input, &name, version, *origin).is_none() {
                self.manifests
                    .insert(instance.clone(), Arc::clone(manifest));
            }
            if !same(version, manifest) {
                self.add_requirer(&Requirer::Instance(instance), &manifest.deps, false);
            }
        }
        if !chosen.is_empty() {
            self.selected.insert(name.clone(), chosen);
        }
        self.names.insert(name, state);
    }

    /// Record what `requirer` requires, marking each target dirty.
    fn add_requirer(&mut self, requirer: &Req<M>, deps: &[Dependency<Sc<M>, Nm<M>>], root: bool) {
        let mut state = RequirerState {
            contributions: Vec::new(),
            local: BTreeMap::new(),
            refusals: Vec::new(),
            notes: Vec::new(),
        };
        for dep in deps {
            let class = dep.class();
            if class == DepClass::Dev && !root {
                continue;
            }
            match dep {
                Dependency::BadName { raw, reason, .. } => match class {
                    // The root's own manifest is never optional: refused.
                    _ if root => state.refusals.push(ResolveRefusal::NameInvalid {
                        raw: raw.clone(),
                        requirer: requirer.clone(),
                        class,
                        reason: reason.clone(),
                    }),
                    // Never resolved: costs nothing.
                    DepClass::OptionalPeer => {}
                    DepClass::Optional => state.notes.push(ResolveNote::OptionalDropped {
                        requirer: requirer.clone(),
                        dropped: Dropped::BadName {
                            raw: raw.clone(),
                            reason: reason.clone(),
                        },
                    }),
                    _ => state.refusals.push(ResolveRefusal::NameInvalid {
                        raw: raw.clone(),
                        requirer: requirer.clone(),
                        class,
                        reason: reason.clone(),
                    }),
                },
                Dependency::Edge { name, spec, .. } => {
                    let dropped = match (class, spec) {
                        // The root's own specs are registry ranges or
                        // refused, whatever the class.
                        (_, Spec::NotRegistry { .. } | Spec::Tag { .. } | Spec::Invalid { .. })
                            if root =>
                        {
                            state
                                .refusals
                                .extend(spec_refusal::<M>(name, requirer, class, spec));
                            continue;
                        }
                        // Ranges, and every optional peer spec, are the
                        // target's to evaluate: an optional peer's spec
                        // matters only once the name is present.
                        (_, Spec::Range(_)) | (DepClass::OptionalPeer, _) => {
                            self.reqs
                                .entry(name.clone())
                                .or_default()
                                .insert((requirer.clone(), class), spec.clone());
                            self.dirty.insert(name.clone());
                            state.contributions.push((name.clone(), class));
                            continue;
                        }
                        (DepClass::Optional, Spec::NotRegistry { spec }) => {
                            DropReason::NotRegistry { spec: spec.clone() }
                        }
                        (
                            DepClass::Optional,
                            Spec::Invalid {
                                spec,
                                reason,
                                strictness: Strictness::Shared,
                            },
                        ) => DropReason::InvalidRange {
                            spec: spec.clone(),
                            reason: reason.clone(),
                        },
                        _ => {
                            state
                                .refusals
                                .extend(spec_refusal::<M>(name, requirer, class, spec));
                            continue;
                        }
                    };
                    state.notes.push(ResolveNote::OptionalDropped {
                        requirer: requirer.clone(),
                        dropped: Dropped::Named {
                            name: name.clone(),
                            reason: dropped.clone(),
                        },
                    });
                    state.local.insert(
                        (name.clone(), class),
                        EdgeTarget::Absent(Absence::Dropped(dropped)),
                    );
                }
            }
        }
        self.requirers.insert(requirer.clone(), state);
    }

    /// Retract what `requirer` required, marking each target dirty.
    fn remove_requirer(&mut self, requirer: &Req<M>) {
        let Some(state) = self.requirers.remove(requirer) else {
            return;
        };
        for (name, class) in state.contributions {
            if let Some(reqs) = self.reqs.get_mut(&name) {
                reqs.remove(&(requirer.clone(), class));
                if reqs.is_empty() {
                    self.reqs.remove(&name);
                }
            }
            self.dirty.insert(name);
        }
    }

    fn versions_by_name(&self) -> BTreeMap<Nm<M>, Vec<Ver<M>>> {
        self.selected
            .iter()
            .map(|(name, chosen)| (name.clone(), chosen.keys().cloned().collect()))
            .collect()
    }

    /// The state a repeat is judged by: each name's versions, each with
    /// whether it carries the lock's manifest (its requirements turn on
    /// that too), and the dirty set.
    fn fingerprint(&self) -> Fingerprint<M> {
        (
            self.selected
                .iter()
                .map(|(name, chosen)| {
                    let versions = chosen
                        .iter()
                        .map(|(version, (origin, _))| {
                            let held = lock_held::<M>(self.input, name, version, *origin).is_some();
                            (version.clone(), held)
                        })
                        .collect();
                    (name.clone(), versions)
                })
                .collect(),
            self.dirty.iter().cloned().collect(),
        )
    }

    /// Everything the root reaches through the current edges. An optional
    /// peer's edge names its name but reaches no instance: it binds only to
    /// a name something else requires, so an instance that only optional
    /// peers reach (a cycle hanging off one) is kept alive by nothing.
    fn reach(&self) -> Reach<M> {
        let mut reach = Reach {
            instances: BTreeSet::new(),
            names: BTreeSet::new(),
        };
        let mut queue = vec![Requirer::Root];
        while let Some(requirer) = queue.pop() {
            let Some(state) = self.requirers.get(&requirer) else {
                continue;
            };
            for (name, class) in &state.contributions {
                reach.names.insert(name.clone());
                if *class == DepClass::OptionalPeer {
                    continue;
                }
                let target = self
                    .names
                    .get(name)
                    .and_then(|s| s.targets.get(&(requirer.clone(), *class)));
                if let Some(EdgeTarget::Instance(instance)) = target
                    && self
                        .selected
                        .get(name)
                        .is_some_and(|c| c.contains_key(&instance.version))
                    && reach.instances.insert(instance.clone())
                {
                    queue.push(Requirer::Instance(instance.clone()));
                }
            }
        }
        reach
    }

    /// Drop every selected instance the root no longer reaches (a cycle
    /// that only keeps itself alive), retracting its edges. Whether it
    /// dropped any.
    fn sweep(&mut self) -> bool {
        let reach = self.reach();
        let unreachable: Vec<Id<M>> = self
            .selected
            .iter()
            .flat_map(|(name, chosen)| chosen.keys().map(|v| id::<M>(name, v)))
            .filter(|instance| !reach.instances.contains(instance))
            .collect();
        for instance in &unreachable {
            if let Some(chosen) = self.selected.get_mut(&instance.name) {
                chosen.remove(&instance.version);
                if chosen.is_empty() {
                    self.selected.remove(&instance.name);
                }
            }
            self.remove_requirer(&Requirer::Instance(instance.clone()));
            self.dirty.insert(instance.name.clone());
        }
        !unreachable.is_empty()
    }

    /// Read the settled state: any anchor mismatch, the reached names'
    /// source errors, then their refusals; build the graph and hold it to
    /// [`placement_refusals`]; then verify the new instances.
    async fn finish(
        mut self,
        source: &M,
        concurrency: usize,
        placement: Placement,
    ) -> Result<ResolutionOf<M>, ResolveErrorOf<M>> {
        if let Some(error) = self.anchor_error() {
            return Err(ResolveError::Source(error));
        }
        let reach = self.reach();
        for name in &reach.names {
            if let Some(error) = self.names.get_mut(name).and_then(|s| s.error.take()) {
                return Err(ResolveError::Source(error));
            }
        }
        let mut refusals = Vec::new();
        let mut notes = Vec::new();
        let mut allowance = BTreeMap::new();
        if let Some(root) = self.requirers.get(&Requirer::Root) {
            refusals.extend(root.refusals.iter().cloned());
            notes.extend(root.notes.iter().cloned());
        }
        let names: BTreeSet<&Nm<M>> = reach
            .names
            .iter()
            .chain(reach.instances.iter().map(|i| &i.name))
            .collect();
        for name in names {
            if reach.names.contains(name)
                && let Some(state) = self.names.get(name)
            {
                refusals.extend(state.refusals.iter().cloned());
                notes.extend(state.notes.iter().cloned());
                if let Some(slots) = &state.allowance {
                    allowance.insert(name.clone(), slots.clone());
                }
            }
            for instance in reach.instances.iter().filter(|i| i.name == *name) {
                if let Some(state) = self.requirers.get(&Requirer::Instance(instance.clone())) {
                    refusals.extend(state.refusals.iter().cloned());
                    notes.extend(state.notes.iter().cloned());
                }
            }
        }
        for (name, slots) in self.input.policy.allowances() {
            let chosen = self.selected.get(name);
            if chosen.map_or(0, BTreeMap::len) < 2 {
                notes.push(ResolveNote::UnusedAllowance {
                    name: name.clone(),
                    slots: slots.clone(),
                });
                continue;
            }
            for slot in slots {
                if !chosen.is_some_and(|c| c.keys().any(|v| slot.contains(v))) {
                    notes.push(ResolveNote::UnusedSlot {
                        name: name.clone(),
                        slot: slot.clone(),
                    });
                }
            }
        }
        if !refusals.is_empty() {
            return Err(ResolveError::Refused(Box::new(Refused {
                refusals,
                notes,
                allowance,
            })));
        }
        let root = self.edges(&Requirer::Root, &self.input.root, true);
        let instances = reach
            .instances
            .iter()
            .filter_map(|instance| {
                let (origin, manifest) =
                    self.selected.get(&instance.name)?.get(&instance.version)?;
                let edges =
                    self.edges(&Requirer::Instance(instance.clone()), &manifest.deps, false);
                Some((
                    instance.clone(),
                    Instance {
                        origin: *origin,
                        manifest: Arc::clone(manifest),
                        edges,
                    },
                ))
            })
            .collect();
        let resolution = Resolution {
            root,
            instances,
            notes,
        };
        match placement {
            Placement::Checked => {
                let refusals = placement_refusals(&resolution);
                if !refusals.is_empty() {
                    // No allowance answers these: another line only moves
                    // the conflict to the top of `node_modules`.
                    return Err(ResolveError::Refused(Box::new(Refused {
                        refusals,
                        notes: resolution.notes,
                        allowance: BTreeMap::new(),
                    })));
                }
            }
            #[cfg(test)]
            Placement::Unchecked => return Ok(resolution),
        }
        // Every new instance and every kept one the lock left unanchored, in
        // name order: the first failure by that order is the one returned,
        // however the checks interleave.
        let new = reach.instances.iter().filter(|i| {
            self.selected
                .get(&i.name)
                .and_then(|c| c.get(&i.version))
                .is_some_and(|(origin, _)| match origin {
                    Origin::New => true,
                    Origin::Locked => self.input.preference.get(&i.name).is_some_and(|l| {
                        l.iter().any(|l| {
                            l.version == i.version
                                && matches!(l.manifest, LockedManifest::Unanchored)
                        })
                    }),
                })
        });
        let mut checks = futures::stream::iter(new.map(|i| source.verify(&i.name, &i.version)))
            .buffered(concurrency);
        while let Some(checked) = checks.next().await {
            checked.map_err(ResolveError::Source)?;
        }
        Ok(resolution)
    }

    /// `requirer`'s output edges.
    fn edges(
        &self,
        requirer: &Req<M>,
        deps: &[Dependency<Sc<M>, Nm<M>>],
        root: bool,
    ) -> EdgeMap<Sc<M>, Nm<M>> {
        let mut edges: EdgeMap<Sc<M>, Nm<M>> = BTreeMap::new();
        for dep in deps {
            let Dependency::Edge { name, class, spec } = dep else {
                continue;
            };
            if *class == DepClass::Dev && !root {
                continue;
            }
            let local = self
                .requirers
                .get(requirer)
                .and_then(|s| s.local.get(&(name.clone(), *class)));
            let target = local.or_else(|| {
                self.names
                    .get(name)
                    .and_then(|s| s.targets.get(&(requirer.clone(), *class)))
            });
            if let Some(target) = target {
                edges.entry(*class).or_default().insert(
                    name.clone(),
                    ResolvedEdge {
                        spec: spec.clone(),
                        target: target.clone(),
                    },
                );
            }
        }
        edges
    }
}

fn id<M: MetadataSource>(name: &Nm<M>, version: &Ver<M>) -> Id<M> {
    InstanceId {
        name: name.clone(),
        version: version.clone(),
    }
}

/// The refusal for an edge whose spec names no registry range; `None`
/// for a range.
fn spec_refusal<M: MetadataSource>(
    name: &Nm<M>,
    requirer: &Req<M>,
    class: DepClass,
    spec: &SpecOf<M>,
) -> Option<Refusal<M>> {
    let (name, requirer) = (name.clone(), requirer.clone());
    Some(match spec {
        Spec::NotRegistry { spec } => ResolveRefusal::NotRegistrySpec {
            name,
            requirer,
            class,
            spec: spec.clone(),
        },
        Spec::Tag { tag } => ResolveRefusal::TagSpec {
            name,
            requirer,
            class,
            tag: tag.clone(),
        },
        Spec::Invalid {
            spec,
            reason,
            strictness,
        } => ResolveRefusal::RangeInvalid {
            name,
            requirer,
            class,
            spec: spec.clone(),
            reason: reason.clone(),
            strictness: *strictness,
        },
        Spec::Range(_) => return None,
    })
}

fn requirement<M: MetadataSource>((key, range): Ranged<'_, M>) -> Requirement<Sc<M>, Nm<M>> {
    Requirement {
        requirer: key.0.clone(),
        class: key.1,
        range: range.clone(),
    }
}

/// Evaluate one name against its requirements as of the round's start.
async fn evaluate<M: MetadataSource>(
    ctx: &Ctx<'_, M>,
    name: &Nm<M>,
    reqs: &BTreeMap<Key<M>, SpecOf<M>>,
) -> Evaluation<M> {
    let mut ev = Evaluation {
        chosen: BTreeMap::new(),
        state: NameState::default(),
        versions: None,
        ages: Vec::new(),
        anchor: None,
    };
    let mut hard: Vec<Ranged<'_, M>> = Vec::new();
    let mut soft: Vec<Ranged<'_, M>> = Vec::new();
    let mut soft_bad = Vec::new();
    for (key, spec) in reqs {
        match (key.1, spec) {
            (DepClass::OptionalPeer, Spec::Range(range)) => soft.push((key, range)),
            (DepClass::OptionalPeer, _) => soft_bad.push((key, spec)),
            (_, Spec::Range(range)) => hard.push((key, range)),
            // Only ranges and optional peers are recorded as requirements.
            _ => {}
        }
    }
    if hard.is_empty() {
        // An optional peer nothing else requires: never resolved.
        for (key, _) in &soft {
            ev.state
                .targets
                .insert((*key).clone(), EdgeTarget::Absent(Absence::NotRequired));
        }
        for (key, _) in &soft_bad {
            ev.state
                .targets
                .insert((*key).clone(), EdgeTarget::Absent(Absence::NotRequired));
        }
        return ev;
    }
    // Present: an optional peer's spec now counts.
    for (key, spec) in soft_bad {
        ev.state
            .refusals
            .extend(spec_refusal::<M>(name, &key.0, key.1, spec));
    }

    let locked: Option<Vec<&Ver<M>>> = (!ctx.input.unlock.contains(name))
        .then(|| ctx.input.preference.get(name))
        .flatten()
        .map(|locked| {
            let mut v: Vec<&Ver<M>> = locked.iter().map(|l| &l.version).collect();
            v.sort_by(|a, b| b.cmp(a));
            v.dedup();
            v
        });
    if let Some(versions) = &locked
        && let Some(choice) = locked_choice::<M>(
            versions,
            &hard,
            &soft,
            ctx.input.policy.slots(name),
            ctx.input.routes.get(name),
        )
    {
        finish_choice(ctx, name, &mut ev, choice, &soft, None).await;
        return ev;
    }

    let candidates = if let Some(c) = ctx.versions.get(name) {
        Arc::clone(c)
    } else {
        match ctx.source.versions(name).await {
            Ok(list) => {
                let c = Arc::new(Candidates::new(list));
                ev.versions = Some(Arc::clone(&c));
                c
            }
            Err(e) => {
                ev.state.error = Some(e);
                return ev;
            }
        }
    };

    let mut active = Vec::new();
    let mut unsatisfiable = false;
    for &(key, range) in &hard {
        if candidates.satisfiable(range) {
            active.push((key, range));
        } else if key.1 == DepClass::Optional {
            let reason = DropReason::NoVersion {
                range: range.clone(),
            };
            ev.state.notes.push(ResolveNote::OptionalDropped {
                requirer: key.0.clone(),
                dropped: Dropped::Named {
                    name: name.clone(),
                    reason: reason.clone(),
                },
            });
            ev.state
                .targets
                .insert(key.clone(), EdgeTarget::Absent(Absence::Dropped(reason)));
        } else {
            unsatisfiable = true;
            ev.state.refusals.push(ResolveRefusal::RangeUnsatisfiable {
                name: name.clone(),
                requirement: requirement::<M>((key, range)),
                newest: candidates.newest.clone(),
                unusable: candidates
                    .unusable
                    .iter()
                    .filter(|u| <Sc<M>>::satisfies(range, &u.version))
                    .cloned()
                    .collect(),
            });
        }
    }
    if unsatisfiable {
        return ev;
    }
    if active.is_empty() {
        for (key, _) in &soft {
            ev.state
                .targets
                .insert((*key).clone(), EdgeTarget::Absent(Absence::NotRequired));
        }
        return ev;
    }
    // An optional dependency no published version satisfies is dropped
    // above: the locked versions may answer the rest.
    if active.len() < hard.len()
        && let Some(versions) = &locked
        && let Some(choice) = locked_choice::<M>(
            versions,
            &active,
            &soft,
            ctx.input.policy.slots(name),
            ctx.input.routes.get(name),
        )
    {
        finish_choice(ctx, name, &mut ev, choice, &soft, Some(&candidates)).await;
        return ev;
    }
    if let Some(choice) = select(ctx, name, &candidates, &active, &soft, &mut ev).await {
        finish_choice(ctx, name, &mut ev, choice, &soft, Some(&candidates)).await;
    }
    ev
}

/// The preference's selection, when the locked versions answer every
/// requirement: no listing and no cooldown. A required peer
/// the one locked pick misses leaves the choice to the fresh path, which
/// can tell a conflict from a peer another slot would satisfy. Under an
/// allowance, a requirement goes to the slot the lock's edge took
/// (`routes`) while a kept version there satisfies it, else to the slot of
/// the highest kept version that does.
fn locked_choice<'a, M: MetadataSource>(
    versions: &[&Ver<M>],
    hard: &[Ranged<'a, M>],
    soft: &[Ranged<'a, M>],
    slots: Option<&[SlotOf<M>]>,
    routes: Option<&BTreeMap<Req<M>, SlotOf<M>>>,
) -> Option<Choice<'a, M>> {
    let all =
        |v: &Ver<M>, ranges: &[Ranged<'_, M>]| ranges.iter().all(|(_, r)| <Sc<M>>::satisfies(r, v));
    if let Some(v) = versions
        .iter()
        .find(|v| all(v, hard) && all(v, soft))
        .or_else(|| versions.iter().find(|v| all(v, hard)))
    {
        return Some(Choice::single((*v).clone(), Origin::Locked, hard));
    }
    let slots = slots?;
    let (peers, non_peer): (Vec<_>, Vec<_>) = hard
        .iter()
        .copied()
        .partition(|(k, _)| k.1 == DepClass::Peer);
    let mut groups: BTreeMap<&SlotOf<M>, Vec<Ranged<'a, M>>> = BTreeMap::new();
    for (key, range) in non_peer {
        let routed = routes
            .and_then(|routes| routes.get(&key.0))
            .and_then(|route| slots.iter().find(|s| *s == route))
            .filter(|slot| {
                versions
                    .iter()
                    .any(|v| slot.contains(v) && <Sc<M>>::satisfies(range, v))
            });
        let slot = if let Some(slot) = routed {
            slot
        } else {
            let v = versions
                .iter()
                .find(|v| <Sc<M>>::satisfies(range, v) && slots.iter().any(|s| s.contains(v)))?;
            slots.iter().find(|s| s.contains(v))?
        };
        groups.entry(slot).or_default().push((key, range));
    }
    let mut choice = Choice {
        picks: BTreeMap::new(),
        assigned: Vec::new(),
        peers,
        others: Vec::new(),
    };
    for (slot, group) in groups {
        let v = versions
            .iter()
            .find(|v| slot.contains(v) && all(v, &group))?;
        choice.picks.insert((*v).clone(), Origin::Locked);
        choice
            .assigned
            .extend(group.iter().map(|(k, _)| (*k, (*v).clone())));
    }
    let bound = choice
        .peers
        .iter()
        .all(|(_, r)| choice.picks.keys().any(|v| <Sc<M>>::satisfies(r, v)));
    if choice.picks.len() < 2 && !bound {
        return None;
    }
    Some(choice)
}

/// Pick from the satisfying candidates of the first tier, newest first,
/// skipping what the cooldown holds back; never falls to a later tier.
async fn pick_in_tier<M: MetadataSource>(
    ctx: &Ctx<'_, M>,
    name: &Nm<M>,
    candidates: &Candidates<Sc<M>>,
    tier: &[&(Ver<M>, Tier)],
    requirements: &[Ranged<'_, M>],
    ev: &mut Evaluation<M>,
) -> Pick<M> {
    let Some((first, _)) = tier.first().copied() else {
        return Pick::Unsatisfiable;
    };
    let cooldown = ctx.input.policy.cooldown();
    let Some(cutoff) = ctx.cutoff.filter(|_| !cooldown.exempts(name)) else {
        note_pick::<M>(name, first, candidates, &[], ev);
        return Pick::Got(first.clone());
    };
    let mut held = Vec::new();
    for (version, _) in tier.iter().copied() {
        let instance = id::<M>(name, version);
        let known = ctx.ages.get(&instance).copied().or_else(|| {
            ev.ages
                .iter()
                .find(|(v, _)| v == version)
                .map(|&(_, age)| age)
        });
        let age = if let Some(age) = known {
            age
        } else {
            match ctx.source.release_age(name, version, cutoff).await {
                Ok(age) => {
                    ev.ages.push((version.clone(), age));
                    age
                }
                Err(e) => {
                    ev.state.error = Some(e);
                    return Pick::Failed;
                }
            }
        };
        match age {
            ReleaseAge::Older => {
                note_pick::<M>(name, version, candidates, &held, ev);
                return Pick::Got(version.clone());
            }
            ReleaseAge::Younger { published } => held.push(HeldBack {
                version: version.clone(),
                published: Some(published),
                qualifies_at: cooldown.qualifies_at(published),
            }),
            ReleaseAge::Unknown => held.push(HeldBack {
                version: version.clone(),
                published: None,
                qualifies_at: None,
            }),
        }
    }
    Pick::Held(ResolveRefusal::Cooldown {
        name: name.clone(),
        requirements: requirements.iter().copied().map(requirement::<M>).collect(),
        held,
    })
}

/// The notes a new pick leaves: deprecated, above the promoted version,
/// newer candidates held back.
fn note_pick<M: MetadataSource>(
    name: &Nm<M>,
    version: &Ver<M>,
    candidates: &Candidates<Sc<M>>,
    held: &[HeldBack<Sc<M>>],
    ev: &mut Evaluation<M>,
) {
    let instance = id::<M>(name, version);
    let tier = candidates.tier_of(version);
    if tier.is_some_and(Tier::is_deprecated) {
        ev.state.notes.push(ResolveNote::Deprecated {
            instance: instance.clone(),
        });
    }
    if tier.is_some_and(Tier::is_above)
        && let Some(promoted) = &candidates.promoted
    {
        ev.state.notes.push(ResolveNote::AbovePromoted {
            instance: instance.clone(),
            promoted: promoted.clone(),
        });
    }
    if !held.is_empty() {
        ev.state.notes.push(ResolveNote::CooldownHeldBack {
            instance,
            held: held.to_vec(),
        });
    }
}

/// One version for every requirement in `hard`: with the optional peers'
/// ranges when some version satisfies them too and passes the cooldown,
/// else without. A soft range never causes a refusal on its own.
async fn pick_single<M: MetadataSource>(
    ctx: &Ctx<'_, M>,
    name: &Nm<M>,
    candidates: &Candidates<Sc<M>>,
    hard: &[Ranged<'_, M>],
    soft: &[Ranged<'_, M>],
    ev: &mut Evaluation<M>,
) -> Pick<M> {
    let hard_ranges: Vec<&Rng<M>> = hard.iter().map(|(_, r)| *r).collect();
    if !soft.is_empty() {
        let mut both = hard_ranges.clone();
        both.extend(soft.iter().map(|(_, r)| *r));
        let tier = candidates.first_tier(&both, None);
        match pick_in_tier(ctx, name, candidates, &tier, hard, ev).await {
            // Held back: drop the soft ranges, as for no satisfying version.
            Pick::Held(_) | Pick::Unsatisfiable => {}
            done @ (Pick::Got(_) | Pick::Failed) => return done,
        }
    }
    let tier = candidates.first_tier(&hard_ranges, None);
    pick_in_tier(ctx, name, candidates, &tier, hard, ev).await
}

/// Select for a name whose locked versions don't answer: one version when
/// one satisfies every requirement; a required peer's conflict when only
/// the peers keep it from one; else slots, by the policy's allowance or, to
/// collect the whole allowance block, by the one a refusal prints.
async fn select<'a, M: MetadataSource>(
    ctx: &Ctx<'_, M>,
    name: &Nm<M>,
    candidates: &Candidates<Sc<M>>,
    hard: &[Ranged<'a, M>],
    soft: &[Ranged<'a, M>],
    ev: &mut Evaluation<M>,
) -> Option<Choice<'a, M>> {
    match pick_single(ctx, name, candidates, hard, soft, ev).await {
        Pick::Got(v) => return Some(Choice::single(v, Origin::New, hard)),
        Pick::Held(refusal) => {
            ev.state.refusals.push(refusal);
            return None;
        }
        Pick::Failed => return None,
        Pick::Unsatisfiable => {}
    }
    let (peers, non_peer): (Vec<_>, Vec<_>) = hard
        .iter()
        .copied()
        .partition(|(k, _)| k.1 == DepClass::Peer);
    if !peers.is_empty() {
        // The peers alone (some peer's own range when nothing else
        // requires the name) decide nothing: the selection answers the
        // rest, and each peer it misses is a conflict.
        let base = if non_peer.is_empty() {
            vec![peers[0]]
        } else {
            non_peer.clone()
        };
        match pick_single(ctx, name, candidates, &base, soft, ev).await {
            Pick::Got(v) => {
                let mut choice = Choice::single(v, Origin::New, &base);
                choice.peers = peers
                    .into_iter()
                    .filter(|p| !base.iter().any(|b| b.0 == p.0))
                    .collect();
                choice.others = base;
                return Some(choice);
            }
            Pick::Held(refusal) => {
                ev.state.refusals.push(refusal);
                return None;
            }
            Pick::Failed => return None,
            Pick::Unsatisfiable => {}
        }
    }
    let allowed = ctx.input.policy.slots(name).unwrap_or(&[]);
    let Some((_, plan)) = widen::<M>(candidates, allowed, &non_peer) else {
        // Fail closed: a name the widening can't place refuses rather than
        // resolve to nothing.
        ev.state.refusals.push(ResolveRefusal::Unsettled {
            changing: vec![Changing {
                name: name.clone(),
                versions: Vec::new(),
            }],
        });
        return None;
    };
    // The printed entry holds only the slots a requirement was assigned to:
    // an allowed pin or line nothing uses any more is dropped, not carried.
    let entry: Vec<SlotOf<M>> = plan.iter().map(|(slot, _)| slot.clone()).collect();
    if entry.iter().any(|s| !allowed.contains(s)) {
        let needs = non_peer
            .iter()
            .filter_map(|&(key, range)| {
                let pick = candidates.own_pick(range, None)?.clone();
                Some(RangeNeed {
                    requirement: requirement::<M>((key, range)),
                    line: <Sc<M>>::line(&pick),
                    pick,
                })
            })
            .collect();
        // A line conflict when the entry spans two or more lines and one of
        // them is new to the allowance; else the conflict is inside lines
        // already allowed (or the one line), and the entry pins versions.
        let allowed_lines: BTreeSet<_> = allowed.iter().map(Slot::line).collect();
        let entry_lines: BTreeSet<_> = entry.iter().map(Slot::line).collect();
        let new_line = entry_lines.len() > 1 && !entry_lines.is_subset(&allowed_lines);
        // What the allowance as written leaves unanswered, for the bridge's
        // too-narrow text; nothing without an allowance.
        let unanswered = if allowed.is_empty() {
            Vec::new()
        } else {
            plan_slots::<M>(candidates, allowed, &non_peer)
                .err()
                .map_or_else(Vec::new, |(unassigned, _)| {
                    unassigned.into_iter().map(requirement::<M>).collect()
                })
        };
        ev.state.allowance = Some(entry.clone());
        let allowed = allowed.to_vec();
        ev.state.refusals.push(if new_line {
            ResolveRefusal::LineConflict {
                name: name.clone(),
                needs,
                allowed,
                unanswered,
                entry,
            }
        } else {
            ResolveRefusal::RangeConflict {
                name: name.clone(),
                needs,
                allowed,
                unanswered,
                entry,
            }
        });
    }
    let mut choice = Choice {
        picks: BTreeMap::new(),
        assigned: Vec::new(),
        peers,
        others: Vec::new(),
    };
    let locked: Vec<&Ver<M>> = if ctx.input.unlock.contains(name) {
        Vec::new()
    } else {
        let mut v: Vec<&Ver<M>> = ctx
            .input
            .preference
            .get(name)
            .map_or_else(Vec::new, |l| l.iter().map(|l| &l.version).collect());
        v.sort_by(|a, b| b.cmp(a));
        v
    };
    for (slot, group) in plan {
        let ranges: Vec<&Rng<M>> = group.iter().map(|(_, r)| *r).collect();
        let kept = locked
            .iter()
            .find(|v| slot.contains(v) && ranges.iter().all(|r| <Sc<M>>::satisfies(r, v)));
        let (version, origin) = if let Some(v) = kept {
            ((*v).clone(), Origin::Locked)
        } else {
            let tier = candidates.first_tier(&ranges, Some(&slot));
            match pick_in_tier(ctx, name, candidates, &tier, &group, ev).await {
                Pick::Got(v) => (v, Origin::New),
                Pick::Held(refusal) => {
                    ev.state.refusals.push(refusal);
                    return None;
                }
                Pick::Failed | Pick::Unsatisfiable => return None,
            }
        };
        choice
            .assigned
            .extend(group.iter().map(|(k, _)| (*k, version.clone())));
        choice.picks.insert(version, origin);
    }
    Some(choice)
}

/// Slots per requirement under `slots`: each requirement goes to the slot
/// of its own preferred pick among the slots' candidates. `Err` names the
/// requirements no slot answers and the line slots whose requirements no
/// one version satisfies.
#[expect(
    clippy::type_complexity,
    reason = "a plan and its failure, both in the requirement's own types"
)]
fn plan_slots<'a, M: MetadataSource>(
    candidates: &Candidates<Sc<M>>,
    slots: &[SlotOf<M>],
    ranges: &[Ranged<'a, M>],
) -> Result<
    Vec<(SlotOf<M>, Vec<Ranged<'a, M>>)>,
    (Vec<Ranged<'a, M>>, Vec<(SlotOf<M>, Vec<Ranged<'a, M>>)>),
> {
    let mut groups: BTreeMap<SlotOf<M>, Vec<Ranged<'a, M>>> = BTreeMap::new();
    let mut unassigned = Vec::new();
    for &(key, range) in ranges {
        let slot = candidates
            .own_pick(range, Some(slots))
            .and_then(|v| slots.iter().find(|s| s.contains(v)));
        match slot {
            Some(slot) => groups.entry(slot.clone()).or_default().push((key, range)),
            None => unassigned.push((key, range)),
        }
    }
    let (fine, conflicted): (Vec<_>, Vec<_>) = groups.into_iter().partition(|(slot, group)| {
        let ranges: Vec<&Rng<M>> = group.iter().map(|(_, r)| *r).collect();
        !candidates.first_tier(&ranges, Some(slot)).is_empty()
    });
    if unassigned.is_empty() && conflicted.is_empty() {
        Ok(fine)
    } else {
        Err((unassigned, conflicted))
    }
}

/// A widening of `allowed` that answers every requirement,
/// with its plan: a requirement no slot answers adds its own pick's line
/// (its exact pick when that line already holds exact slots), and a line
/// slot whose requirements conflict becomes their exact picks. Each pass
/// adds a slot or splits a line, so it settles; past the pass cap, every
/// requirement's exact pick. `None` only for a requirement with no
/// candidate, which the caller has already dropped or refused.
#[expect(
    clippy::type_complexity,
    reason = "the slots and their plan, in the requirement's own types"
)]
fn widen<'a, M: MetadataSource>(
    candidates: &Candidates<Sc<M>>,
    allowed: &[SlotOf<M>],
    ranges: &[Ranged<'a, M>],
) -> Option<(Vec<SlotOf<M>>, Vec<(SlotOf<M>, Vec<Ranged<'a, M>>)>)> {
    let mut slots = allowed.to_vec();
    for _ in 0..ranges.len() * 2 + 2 {
        match plan_slots::<M>(candidates, &slots, ranges) {
            Ok(plan) => return Some((slots, plan)),
            Err((unassigned, conflicted)) => {
                for (slot, group) in conflicted {
                    slots.retain(|s| *s != slot);
                    for (_, range) in group {
                        let pick = candidates.own_pick(range, Some(std::slice::from_ref(&slot)))?;
                        slots.push(Slot::Exact(pick.clone()));
                    }
                }
                for (_, range) in unassigned {
                    let pick = candidates.own_pick(range, None)?;
                    let line = <Sc<M>>::line(pick);
                    let has_exact = slots
                        .iter()
                        .any(|s| matches!(s, Slot::Exact(_)) && s.line() == line);
                    slots.push(if has_exact {
                        Slot::Exact(pick.clone())
                    } else {
                        Slot::Line(line)
                    });
                }
                slots.sort();
                slots.dedup();
            }
        }
    }
    // Not expected to be reached. Every requirement's own pick as an exact
    // slot always plans: each requirement's first candidate among them is
    // its own pick, which satisfies it alone.
    let mut slots: Vec<SlotOf<M>> = ranges
        .iter()
        .map(|(_, range)| candidates.own_pick(range, None).cloned().map(Slot::Exact))
        .collect::<Option<_>>()?;
    slots.sort();
    slots.dedup();
    let plan = plan_slots::<M>(candidates, &slots, ranges).ok()?;
    Some((slots, plan))
}

/// Bind the requirements to the chosen versions, refuse what can't bind,
/// and load each chosen version's manifest.
async fn finish_choice<M: MetadataSource>(
    ctx: &Ctx<'_, M>,
    name: &Nm<M>,
    ev: &mut Evaluation<M>,
    choice: Choice<'_, M>,
    soft: &[Ranged<'_, M>],
    candidates: Option<&Candidates<Sc<M>>>,
) {
    let instances: Vec<Id<M>> = choice.picks.keys().map(|v| id::<M>(name, v)).collect();
    for (key, version) in &choice.assigned {
        ev.state
            .targets
            .insert((*key).clone(), EdgeTarget::Instance(id::<M>(name, version)));
    }
    for &(key, range) in &choice.peers {
        if instances.len() > 1 {
            ev.state.refusals.push(ResolveRefusal::PeerNeedsContext {
                name: name.clone(),
                peer: requirement::<M>((key, range)),
                candidates: instances.clone(),
            });
        } else if let Some(instance) = instances
            .iter()
            .find(|i| <Sc<M>>::satisfies(range, &i.version))
        {
            ev.state
                .targets
                .insert(key.clone(), EdgeTarget::Instance(instance.clone()));
        } else if let Some(instance) = instances.first()
            && another_slot_satisfies::<M>(
                ctx.input.policy.slots(name),
                candidates,
                &instance.version,
                range,
            )
        {
            // The allowance can't help a required peer: a second slot would
            // need a context per requirer.
            ev.state.refusals.push(ResolveRefusal::PeerNeedsContext {
                name: name.clone(),
                peer: requirement::<M>((key, range)),
                candidates: instances.clone(),
            });
        } else if let Some(instance) = instances.first() {
            ev.state.refusals.push(ResolveRefusal::PeerConflict {
                name: name.clone(),
                selected: instance.version.clone(),
                peer: requirement::<M>((key, range)),
                others: choice
                    .others
                    .iter()
                    .copied()
                    .map(requirement::<M>)
                    .collect(),
            });
        }
    }
    for &(key, range) in soft {
        let satisfying: Vec<&Id<M>> = instances
            .iter()
            .filter(|i| <Sc<M>>::satisfies(range, &i.version))
            .collect();
        match satisfying[..] {
            [one] => {
                ev.state
                    .targets
                    .insert(key.clone(), EdgeTarget::Instance(one.clone()));
            }
            [] => {
                ev.state.targets.insert(
                    key.clone(),
                    EdgeTarget::Absent(Absence::Unsatisfied {
                        selected: instances.clone(),
                    }),
                );
            }
            _ => ev.state.refusals.push(ResolveRefusal::PeerNeedsContext {
                name: name.clone(),
                peer: requirement::<M>((key, range)),
                candidates: satisfying.into_iter().cloned().collect(),
            }),
        }
    }
    for (version, origin) in choice.picks {
        let instance = id::<M>(name, &version);
        // The lock's word on a version counts only for a version kept from
        // it: a fresh pick of the same version reads the source and is
        // verified like any new selection.
        let pinned = (origin == Origin::Locked)
            .then(|| pinned::<M>(ctx.input, name, &version))
            .flatten();
        let held = pinned.and_then(LockedManifest::held).cloned();
        let manifest = match held.or_else(|| ctx.manifests.get(&instance).cloned()) {
            Some(m) => m,
            None => match ctx.source.manifest(name, &version).await {
                Ok(m) => Arc::new(m),
                Err(e) => {
                    ev.state.error = Some(e);
                    ev.chosen.clear();
                    return;
                }
            },
        };
        // A kept version the lock anchors by hash alone: the source's
        // manifest must carry that hash, or the run ends, however later
        // rounds select the name.
        if let Some(LockedManifest::Anchored(anchor)) = pinned
            && let Err(e) = ctx.source.check_anchor(name, &version, &manifest, anchor)
        {
            ev.anchor = Some(e);
            ev.chosen.clear();
            return;
        }
        ev.chosen.insert(version, (origin, manifest));
    }
}

/// What the lock says of `name@version`, if it holds that version.
fn pinned<'a, M: MetadataSource>(
    input: &'a ResolveInputOf<M>,
    name: &Nm<M>,
    version: &Ver<M>,
) -> Option<&'a LockedManifest<Sc<M>, Nm<M>, Ex<M>>> {
    input
        .preference
        .get(name)?
        .iter()
        .find(|l| &l.version == version)
        .map(|l| &l.manifest)
}

/// The manifest the lock carries for a version kept from it.
fn lock_held<'a, M: MetadataSource>(
    input: &'a ResolveInputOf<M>,
    name: &Nm<M>,
    version: &Ver<M>,
    origin: Origin,
) -> Option<&'a Man<M>> {
    if origin != Origin::Locked {
        return None;
    }
    pinned::<M>(input, name, version).and_then(LockedManifest::held)
}

/// Whether `slots` (two or more) hold another slot than `selected`'s with a
/// candidate satisfying `range`.
fn another_slot_satisfies<M: MetadataSource>(
    slots: Option<&[SlotOf<M>]>,
    candidates: Option<&Candidates<Sc<M>>>,
    selected: &Ver<M>,
    range: &Rng<M>,
) -> bool {
    let (Some(slots), Some(candidates)) = (slots, candidates) else {
        return false;
    };
    slots.len() > 1
        && slots
            .iter()
            .filter(|slot| !slot.contains(selected))
            .any(|slot| !candidates.first_tier(&[range], Some(slot)).is_empty())
}

/// The refusal for a resolve that never settled: the names whose versions
/// differ across `window`, with every version they took.
fn unsettled<M: MetadataSource>(window: &[BTreeMap<Nm<M>, Vec<Ver<M>>>]) -> ResolveErrorOf<M> {
    let names: BTreeSet<&Nm<M>> = window.iter().flat_map(BTreeMap::keys).collect();
    let changing = names
        .into_iter()
        .filter_map(|name| {
            let seen: BTreeSet<Option<&Vec<Ver<M>>>> =
                window.iter().map(|snapshot| snapshot.get(name)).collect();
            (seen.len() > 1).then(|| {
                let versions: BTreeSet<&Ver<M>> = seen.into_iter().flatten().flatten().collect();
                Changing {
                    name: name.clone(),
                    versions: versions.into_iter().cloned().collect(),
                }
            })
        })
        .collect();
    ResolveError::Refused(Box::new(Refused {
        refusals: vec![ResolveRefusal::Unsettled { changing }],
        notes: Vec::new(),
        allowance: BTreeMap::new(),
    }))
}
