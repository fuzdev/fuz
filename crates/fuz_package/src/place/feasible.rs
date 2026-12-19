//! Whether a settled graph has a `node_modules` tree: the shapes no tree
//! holds, read from the graph, then placement's own verdict.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Display;

use crate::resolve::{
    Absence, BoundPeer, DepClass, EdgeMap, EdgeTarget, Exposure, InstanceId, Requirement, Requirer,
    Resolution, ResolveRefusal, ResolvedEdge, Spec, TopHolder, VersionScheme,
};

use super::check::{PlacementViolation, check_placement};
use super::placer::place;
use super::tree::{PlacedTree, node_resolve};

/// The refusals of a graph no `node_modules` tree placement builds can
/// hold, by name; empty when [`place`]'s tree passes [`check_placement`].
///
/// Three shapes no tree holds at all, read from the graph:
///
/// - [`ResolveRefusal::OptionalPeerExposed`] at [`Exposure::Top`]: an
///   unsatisfied optional peer's name with an instance in the root's view
///   (the root's targets and their peers' targets, transitively), which
///   must sit at the top of `node_modules`, where every package sees it.
/// - [`ResolveRefusal::OptionalPeerExposed`] at [`Exposure::Beside`]: one
///   with an instance among the peers' targets, transitively, of one of the
///   requirer's own targets (a dependency or a peer): a peer sits beside
///   its requirer, and the requirer sees its target and what sits beside
///   it.
/// - [`ResolveRefusal::TopSlotConflict`]: two instances of one name in the
///   root's view.
///
/// Otherwise the graph is placed and checked, and a tree that fails is
/// [`ResolveRefusal::NoLayout`]: none may exist, or one placement's rules
/// don't build (telling the two apart takes a search, which production
/// doesn't run). A copy only optional peers keep fails the check
/// ([`PlacementViolation::OptionalPeerOnly`]); the refusal names the
/// optional peers bound to one.
#[must_use]
pub fn placement_refusals<S, N, X>(resolution: &Resolution<S, N, X>) -> Vec<ResolveRefusal<S, N>>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    let mut refusals = named_shapes(resolution);
    if refusals.is_empty() {
        let tree = place(resolution);
        if let Err(violations) = check_placement(resolution, &tree) {
            let bound = bound_peers(resolution, &tree, &violations);
            refusals.push(ResolveRefusal::NoLayout {
                peers: involved_peers(resolution, &tree, &violations, bound.is_empty()),
                bound,
                violations,
            });
        }
    }
    refusals
}

/// An unsatisfied optional peer: its name and requirement.
type Forbid<S, N> = (N, Requirement<S, N>);

/// An instance, with the requirement that first reaches it.
type Held<'a, S, N> = (&'a InstanceId<S, N>, Requirement<S, N>);

/// Where a requirer sees a copy it must not: the copy, its holder, and
/// where.
type Exposed<S, N> = (InstanceId<S, N>, Requirement<S, N>, Exposure<S, N>);

/// The shapes no tree holds, by name, then by requirer.
fn named_shapes<S, N, X>(resolution: &Resolution<S, N, X>) -> Vec<ResolveRefusal<S, N>>
where
    S: VersionScheme,
    N: Ord + Clone,
{
    let forbids = forbids(resolution);
    let top = view(resolution);
    let mut out: BTreeMap<(N, usize), ResolveRefusal<S, N>> = BTreeMap::new();
    let mut by_name: BTreeMap<&N, Vec<TopRef<'_, '_, S, N>>> = BTreeMap::new();
    for (id, entry) in &top {
        by_name.entry(&id.name).or_default().push((*id, entry));
    }
    for (name, held) in &by_name {
        if held.len() > 1 {
            out.insert(
                ((*name).clone(), 0),
                ResolveRefusal::TopSlotConflict {
                    name: (*name).clone(),
                    holders: held
                        .iter()
                        .map(|(id, entry)| TopHolder {
                            instance: (*id).clone(),
                            holder: entry.holder.clone(),
                            through: through(&top, &entry.holder),
                            bringers: bringers(resolution, id),
                        })
                        .collect(),
                },
            );
        }
    }
    for (index, (name, peer)) in forbids.iter().enumerate() {
        let exposure = by_name
            .get(name)
            .and_then(|held| held.first())
            .map(|(id, entry)| {
                (
                    (*id).clone(),
                    entry.holder.clone(),
                    Exposure::Top {
                        through: through(&top, &entry.holder),
                    },
                )
            })
            .or_else(|| beside(resolution, peer, name));
        if let Some((exposed, holder, at)) = exposure {
            out.insert(
                (name.clone(), index + 1),
                ResolveRefusal::OptionalPeerExposed {
                    name: name.clone(),
                    peer: peer.clone(),
                    exposed,
                    holder,
                    at,
                },
            );
        }
    }
    out.into_values().collect()
}

/// Where `peer`'s requirer sees an instance of `name` beside one of its own
/// dependencies: the dependency, the instance, and the peer edge that puts
/// it there.
fn beside<S, N, X>(
    resolution: &Resolution<S, N, X>,
    peer: &Requirement<S, N>,
    name: &N,
) -> Option<Exposed<S, N>>
where
    S: VersionScheme,
    N: Ord + Clone,
{
    let Requirer::Instance(requirer) = &peer.requirer else {
        return None;
    };
    let edges = &resolution.instances.get(requirer)?.edges;
    edges
        .iter()
        .flat_map(|(class, by_name)| by_name.values().map(move |edge| (*class, edge)))
        .filter_map(|(class, edge)| match &edge.target {
            EdgeTarget::Instance(via) => Some((class, via)),
            EdgeTarget::Absent(_) => None,
        })
        .find_map(|(via_class, via)| {
            let seen = peer_closure(resolution, via);
            let (id, holder) = seen.into_iter().find(|(id, _)| id.name == *name)?;
            Some((
                id.clone(),
                holder,
                Exposure::Beside {
                    via: via.clone(),
                    via_class,
                },
            ))
        })
}

/// The instances `from`'s peers reach, transitively, each with the peer
/// edge that first reaches it.
fn peer_closure<'a, S, N, X>(
    resolution: &'a Resolution<S, N, X>,
    from: &'a InstanceId<S, N>,
) -> Vec<Held<'a, S, N>>
where
    S: VersionScheme,
    N: Ord + Clone,
{
    let mut seen: BTreeSet<&InstanceId<S, N>> = BTreeSet::from([from]);
    let mut out = Vec::new();
    let mut queue = VecDeque::from([from]);
    while let Some(at) = queue.pop_front() {
        let Some(instance) = resolution.instances.get(at) else {
            continue;
        };
        for (id, holder) in targets(&Requirer::Instance(at.clone()), &instance.edges, true) {
            if seen.insert(id) {
                queue.push_back(id);
                out.push((id, holder));
            }
        }
    }
    out
}

/// One instance of the root's view: the requirement that first reaches it,
/// and the package.json dependency it hangs from (itself for one).
struct TopEntry<'a, S: VersionScheme, N> {
    holder: Requirement<S, N>,
    anchor: &'a InstanceId<S, N>,
}

/// One entry of the root's view, borrowed.
type TopRef<'v, 'a, S, N> = (&'a InstanceId<S, N>, &'v TopEntry<'a, S, N>);

/// The root's view: its targets, and their peers' targets, transitively,
/// breadth first, so the root's own edge before any peer's.
fn view<'a, S, N, X>(
    resolution: &'a Resolution<S, N, X>,
) -> BTreeMap<&'a InstanceId<S, N>, TopEntry<'a, S, N>>
where
    S: VersionScheme,
    N: Ord + Clone,
{
    let mut seen: BTreeMap<&InstanceId<S, N>, TopEntry<'a, S, N>> = BTreeMap::new();
    let mut queue: VecDeque<&InstanceId<S, N>> = VecDeque::new();
    for (id, holder) in targets(&Requirer::Root, &resolution.root, false) {
        if !seen.contains_key(id) {
            seen.insert(id, TopEntry { holder, anchor: id });
            queue.push_back(id);
        }
    }
    while let Some(at) = queue.pop_front() {
        let Some(instance) = resolution.instances.get(at) else {
            continue;
        };
        let anchor = seen.get(at).map_or(at, |entry| entry.anchor);
        for (id, holder) in targets(&Requirer::Instance(at.clone()), &instance.edges, true) {
            if !seen.contains_key(id) {
                seen.insert(id, TopEntry { holder, anchor });
                queue.push_back(id);
            }
        }
    }
    seen
}

/// The package.json dependency whose peers put `holder`'s requirer at the
/// top, when that requirer isn't package.json or one of its dependencies.
fn through<S, N>(
    top: &BTreeMap<&InstanceId<S, N>, TopEntry<'_, S, N>>,
    holder: &Requirement<S, N>,
) -> Option<InstanceId<S, N>>
where
    S: VersionScheme,
    N: Ord + Clone,
{
    let Requirer::Instance(at) = &holder.requirer else {
        return None;
    };
    let anchor = top.get(at)?.anchor;
    (anchor != at).then(|| anchor.clone())
}

/// Every requirer with an edge to `id` that keeps it in the graph (any but
/// an optional peer's), the root first.
fn bringers<S, N, X>(resolution: &Resolution<S, N, X>, id: &InstanceId<S, N>) -> Vec<Requirer<S, N>>
where
    S: VersionScheme,
    N: Ord + Clone,
{
    let brings = |edges: &EdgeMap<S, N>| {
        edges
            .iter()
            .filter(|(class, _)| **class != DepClass::OptionalPeer)
            .flat_map(|(_, by_name)| by_name.values())
            .any(|edge| matches!(&edge.target, EdgeTarget::Instance(t) if t == id))
    };
    std::iter::once((Requirer::Root, &resolution.root))
        .chain(
            resolution
                .instances
                .iter()
                .map(|(at, instance)| (Requirer::Instance(at.clone()), &instance.edges)),
        )
        .filter(|(_, edges)| brings(edges))
        .map(|(requirer, _)| requirer)
        .collect()
}

/// The instances `edges` target (only the peers', with `peers_only`), each
/// with its requirement; an edge with no range (none in a settled graph)
/// is left out.
fn targets<'a, S, N>(
    requirer: &Requirer<S, N>,
    edges: &'a EdgeMap<S, N>,
    peers_only: bool,
) -> Vec<Held<'a, S, N>>
where
    S: VersionScheme,
    N: Clone,
{
    edges
        .iter()
        .filter(|(class, _)| !peers_only || is_peer(**class))
        .flat_map(|(class, by_name)| by_name.values().map(move |edge| (*class, edge)))
        .filter_map(|(class, edge)| match &edge.target {
            EdgeTarget::Instance(id) => {
                requirement(requirer.clone(), class, edge).map(|holder| (id, holder))
            }
            EdgeTarget::Absent(_) => None,
        })
        .collect()
}

/// Every optional peer the selection doesn't satisfy, the root's first,
/// then by requirer.
fn forbids<S, N, X>(resolution: &Resolution<S, N, X>) -> Vec<Forbid<S, N>>
where
    S: VersionScheme,
    N: Ord + Clone,
{
    std::iter::once((Requirer::Root, &resolution.root))
        .chain(
            resolution
                .instances
                .iter()
                .map(|(id, instance)| (Requirer::Instance(id.clone()), &instance.edges)),
        )
        .flat_map(|(requirer, edges)| {
            edges.iter().flat_map(move |(class, by_name)| {
                let requirer = requirer.clone();
                by_name.iter().filter_map(move |(name, edge)| {
                    matches!(edge.target, EdgeTarget::Absent(Absence::Unsatisfied { .. }))
                        .then(|| requirement(requirer.clone(), *class, edge))
                        .flatten()
                        .map(|peer| (name.clone(), peer))
                })
            })
        })
        .collect()
}

/// Each optional peer bound to a copy that only optional peers reach: the
/// dependents whose optional peer resolves to a
/// [`PlacementViolation::OptionalPeerOnly`] copy.
fn bound_peers<S, N, X>(
    resolution: &Resolution<S, N, X>,
    tree: &PlacedTree<S, N>,
    violations: &[PlacementViolation<S, N>],
) -> Vec<BoundPeer<S, N>>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    let copies = tree.by_path();
    let dependents = std::iter::once(("", Requirer::Root, &resolution.root)).chain(
        copies.iter().filter_map(|(path, id)| {
            resolution
                .instances
                .get(*id)
                .map(|i| (*path, Requirer::Instance((*id).clone()), &i.edges))
        }),
    );
    let lonely: BTreeSet<&str> = violations
        .iter()
        .filter_map(|v| match v {
            PlacementViolation::OptionalPeerOnly { path, .. } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    for (from, requirer, edges) in dependents {
        for (name, edge) in edges.get(&DepClass::OptionalPeer).into_iter().flatten() {
            let EdgeTarget::Instance(instance) = &edge.target else {
                continue;
            };
            let reaches = node_resolve(&copies, from, &name.to_string())
                .is_some_and(|(path, _)| lonely.contains(path));
            if reaches
                && let Some(peer) = requirement(requirer.clone(), DepClass::OptionalPeer, edge)
            {
                out.push(BoundPeer {
                    name: name.clone(),
                    peer,
                    instance: instance.clone(),
                });
            }
        }
    }
    out
}

/// The unsatisfied optional peers a failed tree's violations touch: the
/// requirer or the name among what they name. With `fall_back`, every one
/// when none does.
fn involved_peers<S, N, X>(
    resolution: &Resolution<S, N, X>,
    tree: &PlacedTree<S, N>,
    violations: &[PlacementViolation<S, N>],
    fall_back: bool,
) -> Vec<Forbid<S, N>>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    let by_path = tree.by_path();
    let mut ids: BTreeSet<&InstanceId<S, N>> = BTreeSet::new();
    let mut at = |path: &crate::entry::InstallPath| {
        if let Some(id) = by_path.get(path.as_str()) {
            ids.insert(*id);
        }
    };
    let mut named: Vec<&InstanceId<S, N>> = Vec::new();
    for violation in violations {
        match violation {
            PlacementViolation::Unplaced { instance }
            | PlacementViolation::BadPath { instance, .. }
            | PlacementViolation::UnknownInstance { instance, .. }
            | PlacementViolation::Unreached { instance, .. }
            | PlacementViolation::OptionalPeerOnly { instance, .. } => named.push(instance),
            PlacementViolation::WrongTarget {
                dependent,
                target,
                reached,
                ..
            } => {
                at(dependent);
                named.push(target);
                named.extend(reached);
            }
            PlacementViolation::ReachesHidden {
                dependent, reached, ..
            } => {
                at(dependent);
                named.push(reached);
            }
            PlacementViolation::PeerLocal { dependent, path } => {
                at(dependent);
                at(path);
            }
            PlacementViolation::Orphan { path } => at(path),
            PlacementViolation::SharedPath { instances, .. } => named.extend(instances),
        }
    }
    ids.extend(named);
    let names: BTreeSet<&N> = ids.iter().map(|id| &id.name).collect();
    let all = forbids(resolution);
    let touched: Vec<Forbid<S, N>> = all
        .iter()
        .filter(|(name, peer)| {
            names.contains(name)
                || matches!(&peer.requirer, Requirer::Instance(id) if ids.contains(id))
        })
        .cloned()
        .collect();
    if touched.is_empty() && fall_back {
        all
    } else {
        touched
    }
}

/// `edge` from `requirer` as refusal data; `None` for a spec that is no
/// range, which no edge to an instance or unsatisfied peer carries.
fn requirement<S: VersionScheme, N>(
    requirer: Requirer<S, N>,
    class: DepClass,
    edge: &ResolvedEdge<S, N>,
) -> Option<Requirement<S, N>> {
    match &edge.spec {
        Spec::Range(range) => Some(Requirement {
            requirer,
            class,
            range: range.clone(),
        }),
        Spec::NotRegistry { .. } | Spec::Tag { .. } | Spec::Invalid { .. } => None,
    }
}

const fn is_peer(class: DepClass) -> bool {
    matches!(class, DepClass::Peer | DepClass::OptionalPeer)
}
