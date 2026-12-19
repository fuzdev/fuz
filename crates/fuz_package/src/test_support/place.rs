//! Placement's test fixtures: the graph shapes no `node_modules` tree can
//! hold, told apart from a placer failure by an exhaustive search, a
//! place-and-check helper, and the resolver's placement refusals held to
//! the same search.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;

use crate::place::{PlacedTree, check_placement, place};

use super::place_search::{Search, SearchRoot, search_tree};
use crate::resolve::{
    Absence, DepClass, EdgeMap, EdgeTarget, Exposure, InstanceId, Resolution, ResolveRefusal,
    VersionScheme,
};

/// A graph shape no tree satisfies under Node's resolution, read from the
/// graph alone (never from a placement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unplaceable {
    /// A requirer with two edges to one name that name different instances,
    /// or one an instance and another an unsatisfied optional peer: Node
    /// resolves a name once per package. npm's adapter folds a manifest's
    /// maps to one edge per name, so only the toy fixtures make it.
    TwoTargets,
    /// A name some optional peer must not reach that the root's
    /// `node_modules` must hold: the root's own edge targets it, or it is a
    /// peer's target of a package held there (the root's targets, and
    /// their peers' targets, transitively, since a peer sits beside its
    /// requirer). Every package sees the root's `node_modules`.
    HiddenAtRoot,
    /// A dependent that must not reach a name, whose own target is the name
    /// or has it among its peers' targets (transitively): a target sits in
    /// the dependent's view, and a peer beside its requirer.
    HiddenInView,
    /// Two instances of one name the root's `node_modules` must hold (as
    /// [`Unplaceable::HiddenAtRoot`] reads it): a root-level package's peer
    /// bound to a line the root's own edge keeps out of the root slot.
    TwoAtRoot,
    /// None of the shapes above, and the exhaustive search ([`search_tree`])
    /// finds no tree: an unsatisfied optional peer's requirer shares a view
    /// with the name another of its dependents must reach.
    NoTree,
    /// Trees exist, but only ones whose root `node_modules` breaks the
    /// root-slot rule (a name with one instance nested rather than flat,
    /// say), so placement's rules hold none.
    OutsideRules,
}

/// The shape `resolution` has that no tree can hold, if any.
#[must_use]
pub fn unplaceable<S: VersionScheme, N: Ord, X>(
    resolution: &Resolution<S, N, X>,
) -> Option<Unplaceable> {
    let all =
        std::iter::once(&resolution.root).chain(resolution.instances.values().map(|i| &i.edges));
    let mut hidden: BTreeSet<&N> = BTreeSet::new();
    for edges in all {
        let mut targets: BTreeMap<&N, BTreeSet<Option<&InstanceId<S, N>>>> = BTreeMap::new();
        for by_name in edges.values() {
            for (name, edge) in by_name {
                match &edge.target {
                    EdgeTarget::Instance(id) => {
                        targets.entry(name).or_default().insert(Some(id));
                    }
                    EdgeTarget::Absent(Absence::Unsatisfied { .. }) => {
                        hidden.insert(name);
                        targets.entry(name).or_default().insert(None);
                    }
                    EdgeTarget::Absent(_) => {}
                }
            }
        }
        if targets.values().any(|t| t.len() > 1) {
            return Some(Unplaceable::TwoTargets);
        }
    }
    let at_root = in_view(resolution, &resolution.root);
    if at_root.iter().any(|id| hidden.contains(&id.name)) {
        return Some(Unplaceable::HiddenAtRoot);
    }
    for instance in resolution.instances.values() {
        let forbidden: BTreeSet<&N> = instance
            .edges
            .values()
            .flat_map(|by_name| by_name.iter())
            .filter(|(_, edge)| {
                matches!(edge.target, EdgeTarget::Absent(Absence::Unsatisfied { .. }))
            })
            .map(|(name, _)| name)
            .collect();
        if !forbidden.is_empty()
            && in_view(resolution, &instance.edges)
                .iter()
                .any(|id| forbidden.contains(&id.name))
        {
            return Some(Unplaceable::HiddenInView);
        }
    }
    let names: BTreeSet<&N> = at_root.iter().map(|id| &id.name).collect();
    (names.len() < at_root.len()).then_some(Unplaceable::TwoAtRoot)
}

/// What a dependent with `edges` must see: its targets, and their peers'
/// targets, transitively.
fn in_view<'a, S: VersionScheme, N: Ord, X>(
    resolution: &'a Resolution<S, N, X>,
    edges: &'a EdgeMap<S, N>,
) -> BTreeSet<&'a InstanceId<S, N>> {
    let mut seen = BTreeSet::new();
    let mut queue = targets_of(edges, false);
    while let Some(id) = queue.pop() {
        if seen.insert(id)
            && let Some(instance) = resolution.instances.get(id)
        {
            queue.extend(targets_of(&instance.edges, true));
        }
    }
    seen
}

/// The instances `edges` target: every class's, or only the peers'.
fn targets_of<S: VersionScheme, N>(
    edges: &EdgeMap<S, N>,
    peers_only: bool,
) -> Vec<&InstanceId<S, N>> {
    edges
        .iter()
        .filter(|(class, _)| {
            !peers_only || matches!(class, DepClass::Peer | DepClass::OptionalPeer)
        })
        .flat_map(|(_, by_name)| by_name.values())
        .filter_map(|edge| match &edge.target {
            EdgeTarget::Instance(id) => Some(id),
            EdgeTarget::Absent(_) => None,
        })
        .collect()
}

/// How many partial trees [`place_checked`] lets the search visit.
const SEARCH_BUDGET: usize = 200_000;

/// Place `resolution` and check the tree, two-sided: a tree that passes
/// means no named shape ([`unplaceable`]); a tree that fails means the
/// exhaustive search ([`search_tree`]) finds none within placement's
/// rules, and the result is the named shape, [`Unplaceable::OutsideRules`]
/// when a tree outside the rules exists, or [`Unplaceable::NoTree`]. Panics,
/// printing the violations, the tree, the graph, and any tree the search
/// found, when a side doesn't hold or a search runs out of budget.
#[must_use]
pub fn place_checked<S, N, X>(
    resolution: &Resolution<S, N, X>,
) -> (PlacedTree<S, N>, Option<Unplaceable>)
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    let tree = place(resolution);
    let named = unplaceable(resolution);
    let listing = |tree: &PlacedTree<S, N>| {
        tree.copies
            .iter()
            .map(|c| format!("{}={}", c.path.as_str(), c.instance))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let violations = match check_placement(resolution, &tree) {
        Ok(()) => {
            if let Some(kind) = named {
                panic!("{kind:?}, yet the tree passes: {}", listing(&tree));
            }
            return (tree, None);
        }
        Err(violations) => violations
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; "),
    };
    let undecided = |mode: &str| -> ! {
        panic!(
            "undecided, the {mode} search ran out: {violations}\ntree: {}\ngraph:\n{}",
            listing(&tree),
            graph_listing(resolution)
        )
    };
    match search_tree(resolution, SearchRoot::Rules, SEARCH_BUDGET) {
        Search::NoTree => {}
        Search::Found(found) => panic!(
            "the placer missed a tree within the rules: {violations}\ntree: {}\nfound: {}\ngraph:\n{}",
            listing(&tree),
            listing(&found),
            graph_listing(resolution)
        ),
        Search::OutOfBudget => undecided("rules"),
    }
    match search_tree(resolution, SearchRoot::Free, SEARCH_BUDGET) {
        Search::NoTree => (tree, Some(named.unwrap_or(Unplaceable::NoTree))),
        Search::Found(_) if named.is_none() => (tree, Some(Unplaceable::OutsideRules)),
        Search::Found(found) => panic!(
            "{named:?}, yet the search found a tree: {}",
            listing(&found)
        ),
        Search::OutOfBudget => undecided("free"),
    }
}

/// Hold a resolve's placement refusals to the graph they refuse (settled
/// again without them), two-sided like [`place_checked`], whose search must
/// find no tree within placement's rules: a shape [`unplaceable`] names has
/// its refusal ([`Unplaceable::HiddenAtRoot`] an `optional_peer_exposed` at
/// the top, [`Unplaceable::HiddenInView`] one beside a dependency,
/// [`Unplaceable::TwoAtRoot`] a `top_slot_conflict`), and a graph only the
/// search refuses ([`Unplaceable::NoTree`], [`Unplaceable::OutsideRules`])
/// is `no_layout` alone. Returns the shape; panics where a side doesn't
/// hold.
pub fn confirm_placement_refusals<S, N, X>(
    resolution: &Resolution<S, N, X>,
    refusals: &[ResolveRefusal<S, N>],
) -> Unplaceable
where
    S: VersionScheme,
    N: Ord + Clone + Display + std::fmt::Debug,
{
    let (tree, shape) = place_checked(resolution);
    let Some(shape) = shape else {
        panic!(
            "refused, yet the tree passes: {refusals:?}\ngraph:\n{}",
            graph_listing(resolution)
        );
    };
    let _ = tree;
    let named: Vec<Unplaceable> = refusals
        .iter()
        .filter_map(|refusal| match refusal {
            ResolveRefusal::OptionalPeerExposed {
                at: Exposure::Top { .. },
                ..
            } => Some(Unplaceable::HiddenAtRoot),
            ResolveRefusal::OptionalPeerExposed {
                at: Exposure::Beside { .. },
                ..
            } => Some(Unplaceable::HiddenInView),
            ResolveRefusal::TopSlotConflict { .. } => Some(Unplaceable::TwoAtRoot),
            _ => None,
        })
        .collect();
    let no_layout = refusals
        .iter()
        .any(|r| matches!(r, ResolveRefusal::NoLayout { .. }));
    let agrees = match shape {
        Unplaceable::HiddenAtRoot | Unplaceable::HiddenInView | Unplaceable::TwoAtRoot => {
            named.contains(&shape)
        }
        Unplaceable::TwoTargets => !named.is_empty() || no_layout,
        Unplaceable::NoTree | Unplaceable::OutsideRules => no_layout && named.is_empty(),
    };
    assert!(
        agrees,
        "the search reads {shape:?}, the resolver refused {refusals:?}\ngraph:\n{}",
        graph_listing(resolution)
    );
    shape
}

/// The graph one requirer a line: `requirer: class name -> target`.
fn graph_listing<S, N, X>(resolution: &Resolution<S, N, X>) -> String
where
    S: VersionScheme,
    N: Display,
{
    let line = |requirer: String, edges: &EdgeMap<S, N>| {
        let edges: Vec<String> = edges
            .iter()
            .flat_map(|(class, by_name)| {
                by_name.iter().map(move |(name, edge)| {
                    let target = match &edge.target {
                        EdgeTarget::Instance(id) => id.to_string(),
                        EdgeTarget::Absent(Absence::Unsatisfied { .. }) => "unsatisfied".into(),
                        EdgeTarget::Absent(_) => "absent".into(),
                    };
                    format!("{class:?} {name}->{target}")
                })
            })
            .collect();
        format!("  {requirer}: {}", edges.join(", "))
    };
    std::iter::once(line("root".into(), &resolution.root))
        .chain(
            resolution
                .instances
                .iter()
                .map(|(id, instance)| line(id.to_string(), &instance.edges)),
        )
        .collect::<Vec<_>>()
        .join("\n")
}
