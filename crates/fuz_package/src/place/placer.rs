//! The placer: a settled graph into a platform-agnostic `node_modules`
//! tree. The rules, in order, are [`place`]'s doc.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Display;

use crate::entry::InstallPath;
use crate::resolve::{
    Absence, DepClass, EdgeMap, EdgeTarget, InstanceId, Resolution, VersionScheme,
};

use super::tree::{PlacedCopy, PlacedTree, child_path};

/// The deepest a copy is placed: `node_modules` levels below the root. A
/// graph that needs deeper nesting is left unplaced past it, which
/// [`check_placement`](super::check_placement) reports.
pub const MAX_PLACE_DEPTH: usize = 32;

/// What one dependent needs of one name.
#[derive(Debug)]
pub(super) enum Need<'a, S: VersionScheme, N> {
    /// To reach this instance. `peer` when an edge to it is a peer's, which
    /// sits beside the dependent, never under it.
    Target {
        id: &'a InstanceId<S, N>,
        peer: bool,
    },
    /// To reach no copy of the name: an optional peer the selection
    /// doesn't satisfy.
    Forbid,
}

impl<S: VersionScheme, N> Clone for Need<'_, S, N> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: VersionScheme, N> Copy for Need<'_, S, N> {}

/// A dependent's needs by name.
pub(super) type Needs<'a, S, N> = BTreeMap<&'a N, Need<'a, S, N>>;

/// The needs `edges` declare: an edge to an instance is a target (the first
/// by class, when classes disagree; [`check_placement`](super::check_placement)
/// reports the disagreement), an unsatisfied optional peer a name to keep
/// out of reach unless another edge targets the name.
pub(super) fn needs_of<S: VersionScheme, N: Ord>(edges: &EdgeMap<S, N>) -> Needs<'_, S, N> {
    let mut needs: Needs<'_, S, N> = BTreeMap::new();
    for (class, by_name) in edges {
        let peer = matches!(class, DepClass::Peer | DepClass::OptionalPeer);
        for (name, edge) in by_name {
            match &edge.target {
                EdgeTarget::Instance(id) => match needs.get_mut(name) {
                    Some(Need::Target { id: had, peer: p }) => {
                        if *had == id {
                            *p |= peer;
                        }
                    }
                    _ => {
                        needs.insert(name, Need::Target { id, peer });
                    }
                },
                EdgeTarget::Absent(Absence::Unsatisfied { .. }) => {
                    needs.entry(name).or_insert(Need::Forbid);
                }
                EdgeTarget::Absent(_) => {}
            }
        }
    }
    needs
}

/// One node of the placer's tree: the root (no instance) or a copy.
struct Node<'a, S: VersionScheme, N> {
    path: String,
    instance: Option<&'a InstanceId<S, N>>,
    parent: Option<usize>,
    children: BTreeMap<&'a N, usize>,
    depth: usize,
    removed: bool,
}

/// A planned copy: the instance, and the node it goes under.
type Planned<'a, S, N> = (&'a InstanceId<S, N>, usize);

/// Place `resolution` into a `node_modules` tree.
///
/// The rules, in order:
///
/// 1. **The root slots.** One instance per name sits flat at
///    `node_modules/<name>`: the one the root's own edge targets; else the
///    one in the root's view (the root's targets and their peers' targets,
///    transitively: a peer sits beside its requirer, so each must sit
///    there; the highest, should the view hold two, a graph the resolver
///    refuses); else none, for a name some dependent's optional peer must
///    not reach (present but unsatisfied, [`Absence::Unsatisfied`]: hide
///    by nesting); else the name's one instance; else the line with the
///    most dependents (distinct requirers with an edge to it), ties to the
///    higher version. An instance outside the root's view with a peer edge
///    (required or optional) whose target doesn't sit in its name's root
///    slot gives up its root slot (to the name's next line, if any): a
///    peer sits beside its requirer, never under it, so the requirer is
///    placed where it sees that copy. Repeated until no root-slotted
///    instance gives its slot up.
/// 2. **The nesting**, breadth first from the root, each dependent's needs
///    in name order: a target its Node resolution (its own `node_modules`,
///    then each enclosing package's, up to the root's) doesn't reach is
///    placed under the shallowest package on the dependent's chain (the
///    root, the enclosing packages, the dependent itself) below any wrong
///    copy the dependent now reaches, where it conflicts with nothing: the
///    name's slot there is free (and not a hidden name's root slot, though
///    no dependent that must not reach it is placed yet); the copy reaches
///    none of the names it must not reach; every placed copy that would
///    then reach it (no nearer copy of the name on its way up) needs that
///    instance, or doesn't need the name, or takes its own target under
///    itself by the same rule (not the package the copy goes under, not
///    for a peer, never one that must not reach the name); a peer doesn't
///    land under its own requirer; and its peers' targets are reached from
///    there, or placed alongside by the same rule, theirs too. A peer is
///    never placed under the dependent itself. So a second line nests
///    under each requirer that needs it, a hidden name under each package
///    that needs it, and a nested copy's own dependencies cascade to the
///    shallowest ancestor where they conflict with nothing.
/// 3. **The prune**: a copy no dependent reaches as its target is removed
///    with its subtree, until none is left.
///
/// Platform-agnostic: every instance is placed whatever its platform axes;
/// [`host_plan`](super::host_plan) filters for a host. Bundled packages'
/// children are their parent's tarball's and are not placed here.
///
/// Never fails: a need no position answers (or one past
/// [`MAX_PLACE_DEPTH`]) is left unmet, and
/// [`check_placement`](super::check_placement) reports it.
#[must_use]
pub fn place<S, N, X>(resolution: &Resolution<S, N, X>) -> PlacedTree<S, N>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    // TODO: place `inBundle` children under their parent once the graph carries them.
    let mut placer = Placer::new(resolution);
    placer.root_slots();
    placer.nest();
    placer.prune();
    placer.tree()
}

struct Placer<'a, S: VersionScheme, N> {
    root_needs: Needs<'a, S, N>,
    /// The root's view: its targets and their peers' targets, transitively.
    root_view: BTreeSet<&'a InstanceId<S, N>>,
    /// Names some dependent must not reach: never in a root slot, whether
    /// or not that dependent is placed yet.
    hidden: BTreeSet<&'a N>,
    needs: BTreeMap<&'a InstanceId<S, N>, Needs<'a, S, N>>,
    by_name: BTreeMap<&'a N, Vec<&'a InstanceId<S, N>>>,
    nodes: Vec<Node<'a, S, N>>,
    queue: VecDeque<usize>,
}

impl<'a, S, N> Placer<'a, S, N>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    fn new<X>(resolution: &'a Resolution<S, N, X>) -> Self {
        let mut by_name: BTreeMap<&N, Vec<&InstanceId<S, N>>> = BTreeMap::new();
        for id in resolution.instances.keys() {
            by_name.entry(&id.name).or_default().push(id);
        }
        let root_needs = needs_of(&resolution.root);
        let needs: BTreeMap<_, _> = resolution
            .instances
            .iter()
            .map(|(id, instance)| (id, needs_of(&instance.edges)))
            .collect();
        let hidden = std::iter::once(&root_needs)
            .chain(needs.values())
            .flat_map(|needs| needs.iter())
            .filter(|(_, need)| matches!(need, Need::Forbid))
            .map(|(name, _)| *name)
            .collect();
        let mut root_view = BTreeSet::new();
        let mut queue: Vec<&InstanceId<S, N>> = root_needs
            .values()
            .filter_map(|need| match need {
                Need::Target { id, .. } => Some(*id),
                Need::Forbid => None,
            })
            .collect();
        while let Some(id) = queue.pop() {
            if root_view.insert(id) {
                queue.extend(
                    needs
                        .get(id)
                        .into_iter()
                        .flat_map(|n| n.values())
                        .filter_map(|need| match need {
                            Need::Target { id, peer: true } => Some(*id),
                            _ => None,
                        }),
                );
            }
        }
        Self {
            root_needs,
            root_view,
            hidden,
            needs,
            by_name,
            nodes: vec![Node {
                path: String::new(),
                instance: None,
                parent: None,
                children: BTreeMap::new(),
                depth: 0,
                removed: false,
            }],
            queue: VecDeque::new(),
        }
    }

    /// The needs of node `index`: the root's, or its instance's.
    fn node_needs(&self, index: usize) -> Option<&Needs<'a, S, N>> {
        self.nodes[index]
            .instance
            .map_or(Some(&self.root_needs), |id| self.needs.get(id))
    }

    /// The needs of an instance.
    fn instance_needs(
        &self,
        id: &InstanceId<S, N>,
    ) -> impl Iterator<Item = (&'a N, Need<'a, S, N>)> {
        self.needs
            .get(id)
            .into_iter()
            .flat_map(|needs| needs.iter().map(|(name, need)| (*name, *need)))
    }

    /// Rule 1.
    fn root_slots(&mut self) {
        let mut dependents: BTreeMap<&InstanceId<S, N>, usize> = BTreeMap::new();
        for needs in std::iter::once(&self.root_needs).chain(self.needs.values()) {
            for need in needs.values() {
                if let Need::Target { id, .. } = need {
                    *dependents.entry(*id).or_default() += 1;
                }
            }
        }
        let mut excluded: BTreeSet<&InstanceId<S, N>> = BTreeSet::new();
        let slots = loop {
            let mut slots: BTreeMap<&N, (&InstanceId<S, N>, bool)> = BTreeMap::new();
            for (name, ids) in &self.by_name {
                if let Some(Need::Target { id, .. }) = self.root_needs.get(name) {
                    slots.insert(*name, (*id, true));
                    continue;
                }
                if let Some(id) = ids.iter().rev().find(|id| self.root_view.contains(*id)) {
                    slots.insert(*name, (*id, true));
                    continue;
                }
                if self.hidden.contains(name) {
                    continue;
                }
                let best = ids
                    .iter()
                    .filter(|id| !excluded.contains(*id))
                    .max_by(|a, b| {
                        let count = |id: &InstanceId<S, N>| dependents.get(id).copied();
                        count(a)
                            .cmp(&count(b))
                            .then_with(|| a.version.cmp(&b.version))
                    });
                if let Some(id) = best {
                    slots.insert(*name, (*id, false));
                }
            }
            let mut grew = false;
            for (id, rooted) in slots.values() {
                if *rooted || excluded.contains(id) {
                    continue;
                }
                let sees_its_peers = self.instance_needs(id).all(|(name, need)| match need {
                    Need::Target {
                        id: peer,
                        peer: true,
                    } => slots.get(name).is_some_and(|(slotted, _)| *slotted == peer),
                    _ => true,
                });
                if !sees_its_peers {
                    excluded.insert(id);
                    grew = true;
                }
            }
            if !grew {
                break slots;
            }
        };
        for (name, (id, _)) in slots {
            self.add(id, name, 0);
        }
    }

    /// Add a copy of `id` (named `name`) under node `parent`, queued for
    /// its own needs.
    fn add(&mut self, id: &'a InstanceId<S, N>, name: &'a N, parent: usize) -> usize {
        let index = self.nodes.len();
        let path = child_path(&self.nodes[parent].path, &name.to_string());
        let depth = self.nodes[parent].depth + 1;
        self.nodes.push(Node {
            path,
            instance: Some(id),
            parent: Some(parent),
            children: BTreeMap::new(),
            depth,
            removed: false,
        });
        self.nodes[parent].children.insert(name, index);
        self.queue.push_back(index);
        index
    }

    /// Rule 2.
    fn nest(&mut self) {
        self.queue.push_front(0);
        while let Some(at) = self.queue.pop_front() {
            let Some(needs) = self.node_needs(at).cloned() else {
                continue;
            };
            for (name, need) in needs {
                let Need::Target { id, peer } = need else {
                    continue;
                };
                let found = self.lookup(at, name, &[]);
                if found.is_some_and(|(_, reached)| reached == id) {
                    continue;
                }
                let floor = found.map(|(level, _)| self.nodes[level].depth);
                for level in self.chain(at) {
                    if floor.is_some_and(|f| self.nodes[level].depth <= f)
                        || (peer && level == at && at != 0)
                    {
                        continue;
                    }
                    if self.try_place(id, level) {
                        break;
                    }
                }
            }
        }
    }

    /// The chain from the root down to node `at`, `at` included.
    fn chain(&self, at: usize) -> Vec<usize> {
        let mut chain = Vec::new();
        let mut here = Some(at);
        while let Some(index) = here {
            chain.push(index);
            here = self.nodes[index].parent;
        }
        chain.reverse();
        chain
    }

    /// Node's resolution of `name` from node `from`, counting `planned`
    /// copies as placed: the node whose `node_modules` holds the copy, and
    /// the copy's instance.
    fn lookup(
        &self,
        from: usize,
        name: &N,
        planned: &[Planned<'a, S, N>],
    ) -> Option<(usize, &'a InstanceId<S, N>)> {
        let mut here = Some(from);
        while let Some(index) = here {
            let node = &self.nodes[index];
            if let Some(&child) = node.children.get(name) {
                return self.nodes[child].instance.map(|id| (index, id));
            }
            if let Some((id, _)) = planned
                .iter()
                .find(|(id, parent)| *parent == index && id.name == *name)
            {
                return Some((index, *id));
            }
            here = node.parent;
        }
        None
    }

    /// Whether a copy whose package sits at node `from` (a copy's own
    /// `node_modules` empty when `from` is its parent) resolves `name` through
    /// `level`'s `node_modules`: `level` is on its chain, and no nearer
    /// package holds the name.
    fn reaches(&self, from: usize, level: usize, name: &N) -> bool {
        let mut here = Some(from);
        while let Some(index) = here {
            if index == level {
                return true;
            }
            let node = &self.nodes[index];
            if node.children.contains_key(name) {
                return false;
            }
            here = node.parent;
        }
        false
    }

    /// Whether a copy of `id` can go under node `level` with `planned`
    /// copies placed: rule 2's conflicts but for its peers. `Some` lists the
    /// placed copies it would shadow that take their own target under
    /// themselves instead (the shallowest of them per target), which the
    /// caller plans too.
    fn can_place(
        &self,
        id: &'a InstanceId<S, N>,
        level: usize,
        planned: &[Planned<'a, S, N>],
    ) -> Option<Vec<Planned<'a, S, N>>> {
        let name = &id.name;
        if self.nodes[level].depth >= MAX_PLACE_DEPTH
            || (level == 0 && self.hidden.contains(name))
            || self.nodes[level].children.contains_key(name)
            || planned
                .iter()
                .any(|(p, parent)| *parent == level && p.name == *name)
        {
            return None;
        }
        for (forbidden, need) in self.instance_needs(id) {
            if matches!(need, Need::Forbid) && self.lookup(level, forbidden, planned).is_some() {
                return None;
            }
        }
        let mut shadowed: Vec<(usize, &'a InstanceId<S, N>)> = Vec::new();
        for (index, node) in self.nodes.iter().enumerate() {
            if node.removed || !self.reaches(index, level, name) {
                continue;
            }
            match self.node_needs(index).and_then(|needs| needs.get(name)) {
                None => {}
                Some(Need::Forbid) => return None,
                Some(Need::Target { id: wants, peer }) => {
                    let own_child = index == level && index != 0;
                    if *wants == id {
                        if *peer && own_child {
                            return None;
                        }
                    } else if index == level || *peer {
                        // Its own `node_modules` is where the copy goes, or a
                        // peer can't go under its requirer.
                        return None;
                    } else {
                        shadowed.push((index, *wants));
                    }
                }
            }
        }
        for (other, parent) in planned {
            if !self.reaches(*parent, level, name) {
                continue;
            }
            match self.needs.get(*other).and_then(|needs| needs.get(name)) {
                None => {}
                Some(Need::Target { id: wants, .. }) if *wants == id => {}
                Some(_) => return None,
            }
        }
        // A shadowed copy under another that takes the same target reaches
        // that one's copy: only the shallowest of them takes one.
        shadowed.sort_by_key(|(index, _)| self.nodes[*index].depth);
        let mut pushed: Vec<Planned<'a, S, N>> = Vec::new();
        for (index, wants) in shadowed {
            let covered = pushed
                .iter()
                .any(|(target, at)| *target == wants && self.chain(index).contains(at));
            if !covered {
                pushed.push((wants, index));
            }
        }
        Some(pushed)
    }

    /// Place a copy of `id` under node `level`, with its peers' targets
    /// where it doesn't reach them, and theirs: all of them or none.
    fn try_place(&mut self, id: &'a InstanceId<S, N>, level: usize) -> bool {
        let mut planned: Vec<Planned<'a, S, N>> = Vec::new();
        if !self.plan(id, level, &mut planned) {
            return false;
        }
        for (copy, parent) in planned {
            self.add(copy, &copy.name, parent);
        }
        true
    }

    /// Plan a copy of `id` under node `level`; for each placed copy it
    /// would shadow, that copy's own target under it; and for each of its
    /// peers it wouldn't reach, a copy at the shallowest spot on its chain
    /// that works with that peer's own peers planned too. `false` leaves
    /// `planned` as it was.
    fn plan(
        &self,
        id: &'a InstanceId<S, N>,
        level: usize,
        planned: &mut Vec<Planned<'a, S, N>>,
    ) -> bool {
        let Some(pushed) = self.can_place(id, level, planned) else {
            return false;
        };
        let mark = planned.len();
        planned.push((id, level));
        for (target, under) in pushed {
            if !self.plan(target, under, planned) {
                planned.truncate(mark);
                return false;
            }
        }
        for (name, need) in self.instance_needs(id) {
            let Need::Target {
                id: peer,
                peer: true,
            } = need
            else {
                continue;
            };
            let found = self.lookup(level, name, planned);
            if found.is_some_and(|(_, reached)| reached == peer) {
                continue;
            }
            let floor = found.map(|(at, _)| self.nodes[at].depth);
            let placed = self
                .chain(level)
                .into_iter()
                .filter(|at| floor.is_none_or(|f| self.nodes[*at].depth > f))
                .any(|at| self.plan(peer, at, planned));
            if !placed {
                planned.truncate(mark);
                return false;
            }
        }
        true
    }

    /// Rule 3.
    fn prune(&mut self) {
        // Reached outward from the root: a copy inside an unreached package
        // is reached only from within it, so one pass finds them all.
        let mut reached: BTreeSet<usize> = BTreeSet::from([0]);
        let mut queue = vec![0];
        while let Some(index) = queue.pop() {
            let Some(needs) = self.node_needs(index) else {
                continue;
            };
            for (name, need) in needs {
                if let Need::Target { id, .. } = need
                    && let Some((level, reached_id)) = self.lookup(index, name, &[])
                    && reached_id == *id
                    && let Some(&child) = self.nodes[level].children.get(name)
                    && reached.insert(child)
                {
                    queue.push(child);
                }
            }
        }
        for index in 1..self.nodes.len() {
            if !reached.contains(&index) {
                self.remove(index);
            }
        }
    }

    /// Remove node `index` and everything under it.
    fn remove(&mut self, index: usize) {
        if self.nodes[index].removed {
            return;
        }
        if let (Some(parent), Some(id)) = (self.nodes[index].parent, self.nodes[index].instance) {
            self.nodes[parent].children.remove(&id.name);
        }
        let mut stack = vec![index];
        while let Some(at) = stack.pop() {
            self.nodes[at].removed = true;
            stack.extend(std::mem::take(&mut self.nodes[at].children).into_values());
        }
    }

    fn tree(self) -> PlacedTree<S, N> {
        let mut copies: Vec<PlacedCopy<S, N>> = self
            .nodes
            .into_iter()
            .filter(|node| !node.removed)
            .filter_map(|node| {
                node.instance.map(|id| PlacedCopy {
                    path: InstallPath::new(node.path),
                    instance: id.clone(),
                })
            })
            .collect();
        copies.sort_by(|a, b| a.path.cmp(&b.path));
        PlacedTree { copies }
    }
}
