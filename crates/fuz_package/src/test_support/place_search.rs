//! An exhaustive tree search, the placer's oracle in the tests: whether any
//! `node_modules` tree holds a graph. Independent of the placer: it shares
//! only the check.
//!
//! Every copy of a minimal tree is some dependent's reached target, so it
//! sits on that dependent's chain (the dependent's own `node_modules` or an
//! enclosing package's). The search adds copies one unmet need at a time,
//! branching over every level on the dependent's chain below any wrong copy
//! it reaches (a peer never under its own requirer). It prunes only an
//! addition that lets a dependent reach a name it must not reach: copies
//! are only added, so a name reached stays reached. A target need an
//! addition breaks (a nearer copy of another instance) is unmet again and
//! handled like any other, since a later addition nearer still can meet it.
//! A tree with no unmet need goes to [`check_placement`], less the copies
//! nothing reaches.
//!
//! Exhaustive within its bounds: no copy deeper than [`MAX_SEARCH_DEPTH`]
//! levels, and at most the caller's budget of partial trees, past which it
//! answers [`Search::OutOfBudget`] rather than guess.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;

use crate::entry::InstallPath;
use crate::place::{PlacedCopy, PlacedTree, check_placement};
use crate::resolve::{
    Absence, DepClass, EdgeMap, EdgeTarget, InstanceId, Resolution, VersionScheme,
};

/// The deepest the search nests a copy.
const MAX_SEARCH_DEPTH: usize = 6;

/// What the search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Search<S: VersionScheme, N> {
    /// A tree that passes the check.
    Found(PlacedTree<S, N>),
    /// No tree holds the graph.
    NoTree,
    /// The budget ran out first.
    OutOfBudget,
}

/// What one dependent needs of one name, as the search reads it: an
/// instance (and whether through a peer), or no copy at all.
enum Want<'a, S: VersionScheme, N> {
    Target(&'a InstanceId<S, N>, bool),
    Nothing,
}

impl<S: VersionScheme, N> Clone for Want<'_, S, N> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: VersionScheme, N> Copy for Want<'_, S, N> {}

type Wants<'a, S, N> = Vec<(String, Want<'a, S, N>)>;

fn wants_of<S: VersionScheme, N: Display>(edges: &EdgeMap<S, N>) -> Wants<'_, S, N> {
    let mut out = Vec::new();
    for (class, by_name) in edges {
        let peer = matches!(class, DepClass::Peer | DepClass::OptionalPeer);
        for (name, edge) in by_name {
            match &edge.target {
                EdgeTarget::Instance(id) => out.push((name.to_string(), Want::Target(id, peer))),
                EdgeTarget::Absent(Absence::Unsatisfied { .. }) => {
                    out.push((name.to_string(), Want::Nothing));
                }
                EdgeTarget::Absent(_) => {}
            }
        }
    }
    out
}

/// The package directory holding `path`'s `node_modules`, `None` for the
/// root.
fn parent_of(path: &str) -> Option<&str> {
    if path.is_empty() {
        return None;
    }
    Some(path.rfind("/node_modules/").map_or("", |at| &path[..at]))
}

fn child_of(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        format!("node_modules/{name}")
    } else {
        format!("{parent}/node_modules/{name}")
    }
}

fn depth_of(path: &str) -> usize {
    if path.is_empty() {
        0
    } else {
        path.matches("node_modules/").count()
    }
}

/// Node's resolution: the path reached and its instance.
fn reach<'t, 'a, S: VersionScheme, N>(
    tree: &'t BTreeMap<String, &'a InstanceId<S, N>>,
    from: &str,
    name: &str,
) -> Option<(&'t str, &'a InstanceId<S, N>)> {
    let mut dir = Some(from);
    while let Some(here) = dir {
        if let Some((path, id)) = tree.get_key_value(&child_of(here, name)) {
            return Some((path.as_str(), *id));
        }
        dir = parent_of(here);
    }
    None
}

/// Whether `want` from `from` is met in `tree`.
fn met<S: VersionScheme, N: PartialEq>(
    tree: &BTreeMap<String, &InstanceId<S, N>>,
    from: &str,
    name: &str,
    want: Want<'_, S, N>,
) -> bool {
    match (want, reach(tree, from, name)) {
        (Want::Nothing, found) => found.is_none(),
        (Want::Target(id, peer), Some((path, reached))) => {
            let own_child = !from.is_empty() && parent_of(path).is_some_and(|p| p == from);
            reached == id && !(peer && own_child)
        }
        (Want::Target(..), None) => false,
    }
}

struct Searcher<'a, S: VersionScheme, N, X> {
    resolution: &'a Resolution<S, N, X>,
    root: Wants<'a, S, N>,
    wants: BTreeMap<&'a InstanceId<S, N>, Wants<'a, S, N>>,
    empty: Wants<'a, S, N>,
    fixed_root: bool,
    budget: usize,
}

/// Which trees the search considers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchRoot {
    /// Any tree.
    Free,
    /// Only trees whose root `node_modules` holds placement's root slots
    /// ([`rule_root_slots`]) and nothing else, an unreached slot aside.
    Rules,
}

/// Search for a tree holding `resolution`, visiting at most `budget`
/// partial trees.
#[must_use]
pub fn search_tree<S, N, X>(
    resolution: &Resolution<S, N, X>,
    root: SearchRoot,
    budget: usize,
) -> Search<S, N>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    let mut searcher = Searcher {
        resolution,
        root: wants_of(&resolution.root),
        wants: resolution
            .instances
            .iter()
            .map(|(id, instance)| (id, wants_of(&instance.edges)))
            .collect(),
        empty: Vec::new(),
        fixed_root: root == SearchRoot::Rules,
        budget,
    };
    let start: BTreeMap<String, &InstanceId<S, N>> = match root {
        SearchRoot::Free => BTreeMap::new(),
        SearchRoot::Rules => rule_root_slots(resolution)
            .into_iter()
            .map(|(name, id)| (child_of("", &name.to_string()), id))
            .collect(),
    };
    searcher.go(&start)
}

/// The instances `edges`' peers target.
fn peer_targets<S: VersionScheme, N>(edges: &EdgeMap<S, N>) -> Vec<&InstanceId<S, N>> {
    edges
        .iter()
        .filter(|(class, _)| matches!(class, DepClass::Peer | DepClass::OptionalPeer))
        .flat_map(|(_, by_name)| by_name.values())
        .filter_map(|edge| match &edge.target {
            EdgeTarget::Instance(id) => Some(id),
            EdgeTarget::Absent(_) => None,
        })
        .collect()
}

/// Placement's root slots (rule 1 of `fuz_package::place`), restated from
/// the rule's text: the root's own target; else the highest instance in
/// the root's view (its targets and their peers' targets, transitively);
/// else none for a name some optional peer must not reach; else the name's
/// one instance; else the most dependents, ties to the higher version; and
/// an instance whose peer's target isn't in its name's slot gives its slot
/// up (the two kinds before never do), until none does.
#[must_use]
pub fn rule_root_slots<S: VersionScheme, N: Ord, X>(
    resolution: &Resolution<S, N, X>,
) -> BTreeMap<&N, &InstanceId<S, N>> {
    let every =
        std::iter::once(&resolution.root).chain(resolution.instances.values().map(|i| &i.edges));
    let mut hidden = BTreeSet::new();
    let mut dependents: BTreeMap<&InstanceId<S, N>, usize> = BTreeMap::new();
    for edges in every {
        let mut targets = BTreeSet::new();
        for by_name in edges.values() {
            for (name, edge) in by_name {
                match &edge.target {
                    EdgeTarget::Instance(id) => {
                        targets.insert(id);
                    }
                    EdgeTarget::Absent(Absence::Unsatisfied { .. }) => {
                        hidden.insert(name);
                    }
                    EdgeTarget::Absent(_) => {}
                }
            }
        }
        for id in targets {
            *dependents.entry(id).or_default() += 1;
        }
    }
    let mut fixed: BTreeMap<&N, &InstanceId<S, N>> = BTreeMap::new();
    let mut view: BTreeSet<&InstanceId<S, N>> = BTreeSet::new();
    let mut queue = Vec::new();
    for by_name in resolution.root.values() {
        for (name, edge) in by_name {
            if let EdgeTarget::Instance(id) = &edge.target {
                fixed.insert(name, id);
                queue.push(id);
            }
        }
    }
    while let Some(id) = queue.pop() {
        if view.insert(id)
            && let Some(instance) = resolution.instances.get(id)
        {
            queue.extend(peer_targets(&instance.edges));
        }
    }
    for id in &view {
        fixed
            .entry(&id.name)
            .and_modify(|held| {
                if !resolution.root.values().any(|m| m.contains_key(&id.name))
                    && id.version > held.version
                {
                    *held = id;
                }
            })
            .or_insert(id);
    }
    let mut given_up: BTreeSet<&InstanceId<S, N>> = BTreeSet::new();
    loop {
        let mut slots: BTreeMap<&N, &InstanceId<S, N>> = BTreeMap::new();
        for id in resolution.instances.keys() {
            let name = &id.name;
            if let Some(target) = fixed.get(name) {
                slots.insert(name, target);
                continue;
            }
            if hidden.contains(name) || given_up.contains(id) {
                continue;
            }
            let better = slots.get(name).is_none_or(|held| {
                let count = |i: &InstanceId<S, N>| dependents.get(i).copied().unwrap_or(0);
                (count(id), &id.version) > (count(held), &held.version)
            });
            if better {
                slots.insert(name, id);
            }
        }
        let gives_up: Vec<&InstanceId<S, N>> = slots
            .values()
            .copied()
            .filter(|id| !fixed.contains_key(&id.name))
            .filter(|id| {
                resolution.instances.get(*id).is_some_and(|instance| {
                    instance
                        .edges
                        .iter()
                        .filter(|(class, _)| {
                            matches!(class, DepClass::Peer | DepClass::OptionalPeer)
                        })
                        .flat_map(|(_, by_name)| by_name.iter())
                        .any(|(name, edge)| match &edge.target {
                            EdgeTarget::Instance(peer) => slots.get(name) != Some(&peer),
                            EdgeTarget::Absent(_) => false,
                        })
                })
            })
            .collect();
        if gives_up.iter().all(|id| given_up.contains(id)) {
            return slots;
        }
        given_up.extend(gives_up);
    }
}

impl<'a, S, N, X> Searcher<'a, S, N, X>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    /// The wants of the dependent at `path`: the root's, or its instance's
    /// (none for an instance outside the graph, which the search never
    /// places).
    fn wants_at(
        &self,
        path: &str,
        tree: &BTreeMap<String, &'a InstanceId<S, N>>,
    ) -> &Wants<'a, S, N> {
        if path.is_empty() {
            return &self.root;
        }
        tree.get(path)
            .and_then(|id| self.wants.get(*id))
            .unwrap_or(&self.empty)
    }

    /// Search on from `tree`.
    fn go(&mut self, tree: &BTreeMap<String, &'a InstanceId<S, N>>) -> Search<S, N> {
        if self.budget == 0 {
            return Search::OutOfBudget;
        }
        self.budget -= 1;
        // The first unmet need, root first, then copies in path order.
        let dependents: Vec<String> = std::iter::once(String::new())
            .chain(tree.keys().cloned())
            .collect();
        let mut unmet = None;
        'find: for from in &dependents {
            for (name, want) in self.wants_at(from, tree) {
                if let Want::Target(id, peer) = want
                    && !met(tree, from, name, *want)
                {
                    unmet = Some((from.clone(), name.clone(), *id, *peer));
                    break 'find;
                }
            }
        }
        let Some((from, name, id, peer)) = unmet else {
            let placed = PlacedTree {
                copies: self
                    .reached(tree)
                    .into_iter()
                    .map(|(path, id)| PlacedCopy {
                        path: InstallPath::new(path),
                        instance: id.clone(),
                    })
                    .collect(),
            };
            return if check_placement(self.resolution, &placed).is_ok() {
                Search::Found(placed)
            } else {
                Search::NoTree
            };
        };
        // Below any wrong copy `from` reaches now; never under itself for a peer.
        let floor = reach(tree, &from, &name).map(|(path, _)| depth_of(path) - 1);
        let mut chain = vec![from.clone()];
        let mut here = from.as_str();
        while let Some(parent) = parent_of(here) {
            chain.push(parent.to_string());
            here = parent;
        }
        chain.reverse();
        for level in chain {
            if floor.is_some_and(|f| depth_of(&level) <= f)
                || (self.fixed_root && level.is_empty())
                || (peer && level == from && !from.is_empty())
                || depth_of(&level) >= MAX_SEARCH_DEPTH
            {
                continue;
            }
            let path = child_of(&level, &name);
            if tree.contains_key(&path) {
                continue;
            }
            let mut next = tree.clone();
            next.insert(path, id);
            if !self.keeps_met(tree, &next) {
                continue;
            }
            match self.go(&next) {
                Search::NoTree => {}
                done => return done,
            }
        }
        Search::NoTree
    }

    /// `tree` less the copies the root doesn't reach as a target, directly
    /// or through reached copies (a copy inside an unreached package is
    /// reached only from within it).
    fn reached(
        &self,
        tree: &BTreeMap<String, &'a InstanceId<S, N>>,
    ) -> BTreeMap<String, &'a InstanceId<S, N>> {
        let mut reached: BTreeSet<String> = BTreeSet::new();
        let mut queue = vec![String::new()];
        while let Some(from) = queue.pop() {
            for (name, want) in self.wants_at(&from, tree) {
                if let Want::Target(id, _) = want
                    && let Some((path, found)) = reach(tree, &from, name)
                    && found == *id
                    && reached.insert(path.to_string())
                {
                    queue.push(path.to_string());
                }
            }
        }
        tree.iter()
            .filter(|(path, _)| reached.contains(*path))
            .map(|(path, id)| (path.clone(), *id))
            .collect()
    }

    /// Whether every dependent that `before` keeps from a name it must not
    /// reach, `after` still keeps from it. Only those needs prune: a name
    /// reached stays reached as copies are added, while a target need an
    /// addition breaks (a nearer copy of another instance) a later addition
    /// nearer still can meet again.
    fn keeps_met(
        &self,
        before: &BTreeMap<String, &'a InstanceId<S, N>>,
        after: &BTreeMap<String, &'a InstanceId<S, N>>,
    ) -> bool {
        std::iter::once(String::new())
            .chain(after.keys().cloned())
            .all(|from| {
                let new = !before.contains_key(&from) && !from.is_empty();
                self.wants_at(&from, after)
                    .iter()
                    .all(|(name, want)| match want {
                        Want::Target(..) => true,
                        Want::Nothing => {
                            met(after, &from, name, *want)
                                || (!new && !met(before, &from, name, *want))
                        }
                    })
            })
    }
}
