//! A placed tree for one host: each copy's dependency-reason flags, the
//! `--omit` and platform filters over them, and the [`InstallPlan`] the
//! fetch and materialize phases consume.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;

use fuz_crypto::ContentHash;

use crate::Omit;
use crate::entry::InstallPath;
use crate::plan::{FetchInfo, InstallPlan, PackagePlacement};
use crate::platform::Platform;
use crate::resolve::{DepClass, InstanceId, Manifest, Resolution, VersionScheme};

use super::tree::{PlacedTree, node_resolve, parent_path};

/// A copy's dependency-reason flags: which edge classes every path from the
/// root to it crosses.
///
/// Computed over the placed tree, one copy at a time, as npm computes them
/// (arborist's `calc-dep-flags`), so two copies of one instance can differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the five flags are independent facts about the paths to a copy, each read on its own"
)]
pub struct CopyFlags {
    /// Every path crosses a root dev edge.
    pub dev: bool,
    /// Every path crosses an optional edge (an optional peer's included).
    pub optional: bool,
    /// Every path crosses a dev or an optional edge, though some cross no
    /// dev edge and some no optional one: kept unless both classes are
    /// omitted.
    pub dev_optional: bool,
    /// Every path crosses a peer edge.
    pub peer: bool,
    /// No path reaches it but through optional peers.
    pub extraneous: bool,
}

impl CopyFlags {
    /// Every flag set: a copy no walk has reached yet.
    const ALL: Self = Self {
        dev: true,
        optional: true,
        dev_optional: true,
        peer: true,
        extraneous: true,
    };

    /// Whether a copy with these flags is left out under `omit`: the one
    /// omit predicate (`fuz_npm`'s lock reader holds npm's flags to it too).
    #[must_use]
    pub fn omitted_under(self, omit: &[Omit]) -> bool {
        let has = |o: Omit| omit.contains(&o);
        (has(Omit::Dev) && self.dev)
            || (has(Omit::Optional) && self.optional)
            || (has(Omit::Dev) && has(Omit::Optional) && self.dev_optional)
            || (has(Omit::Peer) && self.peer)
    }
}

/// One resolved edge between two placed packages (`""` is the root).
struct FlowEdge<'a> {
    from: &'a str,
    to: &'a str,
    dev: bool,
    optional: bool,
    peer: bool,
}

/// Every dependent's edges resolved through the tree by Node's rule,
/// whatever their target in the graph: arborist walks every edge that
/// resolves to a copy, even one that copy doesn't satisfy, so a dropped
/// optional dependency whose name resolves to another line's copy counts
/// as an edge to it. An edge that resolves to nothing is left out.
fn flow_edges<'a, S, N, X>(
    resolution: &Resolution<S, N, X>,
    copies: &BTreeMap<&'a str, &'a InstanceId<S, N>>,
) -> Vec<FlowEdge<'a>>
where
    S: VersionScheme,
    N: Ord + Display,
{
    let mut out = Vec::new();
    let dependents = std::iter::once(("", &resolution.root)).chain(
        copies
            .iter()
            .filter_map(|(path, id)| resolution.instances.get(*id).map(|i| (*path, &i.edges))),
    );
    for (from, edges) in dependents {
        let from = copies.get_key_value(from).map_or("", |(path, _)| *path);
        for (class, by_name) in edges {
            for name in by_name.keys() {
                if let Some((to, _)) = node_resolve(copies, from, &name.to_string()) {
                    out.push(FlowEdge {
                        from,
                        to,
                        dev: *class == DepClass::Dev,
                        optional: matches!(class, DepClass::Optional | DepClass::OptionalPeer),
                        peer: matches!(class, DepClass::Peer | DepClass::OptionalPeer),
                    });
                }
            }
        }
    }
    out
}

/// Each copy's flags in `tree`, placed from `resolution`.
///
/// Every copy starts with every flag set and the root with none; an edge
/// from a dependent without a flag clears it on its target unless the edge
/// is of that class (an optional peer's edge never clears `extraneous`),
/// until nothing changes; a copy that isn't extraneous clears its enclosing
/// packages' `extraneous`; then `dev_optional` is cleared where `dev` or
/// `optional` is still set. arborist's `calc-dep-flags`, step for step.
#[must_use]
pub fn copy_flags<S, N, X>(
    resolution: &Resolution<S, N, X>,
    tree: &PlacedTree<S, N>,
) -> BTreeMap<InstallPath, CopyFlags>
where
    S: VersionScheme,
    N: Ord + Display,
{
    let copies = tree.by_path();
    let edges = flow_edges(resolution, &copies);
    flags_over(&copies, &edges)
        .into_iter()
        .filter(|(path, _)| !path.is_empty())
        .map(|(path, flags)| (InstallPath::new(path), flags))
        .collect()
}

fn flags_over<'a, V>(
    copies: &BTreeMap<&'a str, V>,
    edges: &[FlowEdge<'a>],
) -> BTreeMap<&'a str, CopyFlags> {
    let mut flags: BTreeMap<&str, CopyFlags> =
        copies.keys().map(|path| (*path, CopyFlags::ALL)).collect();
    flags.insert(
        "",
        CopyFlags {
            dev: false,
            optional: false,
            dev_optional: false,
            peer: false,
            extraneous: false,
        },
    );
    let mut out: BTreeMap<&str, Vec<&FlowEdge<'_>>> = BTreeMap::new();
    for edge in edges {
        out.entry(edge.from).or_default().push(edge);
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut queue: Vec<&str> = vec![""];
    while let Some(node) = queue.pop() {
        seen.insert(node);
        let from = flags[node];
        if !from.extraneous {
            let mut parent = parent_path(node);
            while let Some(p) = parent.filter(|p| !p.is_empty()) {
                match flags.get_mut(p) {
                    Some(f) if f.extraneous => f.extraneous = false,
                    _ => break,
                }
                parent = parent_path(p);
            }
        }
        for edge in out.get(node).map_or(&[][..], Vec::as_slice) {
            let Some(to) = flags.get_mut(edge.to) else {
                continue;
            };
            let mut changed = false;
            let mut clear = |flag: &mut bool, when: bool| {
                if *flag && when {
                    *flag = false;
                    changed = true;
                }
            };
            clear(
                &mut to.extraneous,
                !(from.extraneous || (edge.peer && edge.optional)),
            );
            clear(&mut to.dev, !from.dev && !edge.dev);
            clear(&mut to.optional, !from.optional && !edge.optional);
            clear(
                &mut to.dev_optional,
                !from.dev_optional && !from.dev && !from.optional && !edge.dev && !edge.optional,
            );
            clear(&mut to.peer, !from.peer && !edge.peer);
            if changed {
                queue.push(edge.to);
            }
        }
    }
    seen.remove("");
    for path in seen {
        if let Some(f) = flags.get_mut(path)
            && f.dev_optional
            && (f.dev || f.optional)
        {
            f.dev_optional = false;
        }
    }
    flags
}

/// What the plan needs of an instance beyond the engine's manifest: the
/// ecosystem's word for its artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    /// The tarball's content hash: the fetch set's and the cache's key.
    pub content_hash: ContentHash,
    /// Where it is fetched from.
    pub resolved: String,
    /// Whether it declares an install script (reported, never run).
    pub has_install_script: bool,
}

/// Why a placed tree has no plan for a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRefusal<S: VersionScheme, N, E> {
    /// A copy the host can't run that isn't optional on every path to it,
    /// and isn't omitted.
    PlatformRequired {
        /// Where it is placed.
        path: InstallPath,
        /// The instance.
        instance: InstanceId<S, N>,
    },
    /// The ecosystem refused to name an artifact for a copy the plan
    /// installs.
    Artifact {
        /// Where it is placed.
        path: InstallPath,
        /// The instance.
        instance: InstanceId<S, N>,
        /// The ecosystem's reason.
        error: E,
    },
}

/// The install plan for `host` under `omit`, from `tree` placed from
/// `resolution`; `artifact` names each installed copy's tarball (the
/// ecosystem's seam: npm's integrity and `resolved` live in its manifest
/// extra).
///
/// A copy is installed unless its flags ([`copy_flags`]) are omitted
/// ([`CopyFlags::omitted_under`]) or it is inert. Every copy is visited in
/// path order, as arborist visits its inventory: an optional copy (not
/// already inert) the host can't run makes inert itself, each dependent
/// that reaches it through a non-optional edge up to the optional
/// boundary, and what only those reach (arborist's `optionalSet`); a copy
/// that is not optional and not omitted and the host can't run is
/// refused. An inert copy that isn't omitted is listed in `skipped`, an
/// installed one with an install script in `skipped_scripts`. Placements
/// are sorted parent before child (by depth, stable over path order); the
/// fetch set holds each content hash once. The plan has no links: a graph
/// holds only registry packages.
///
/// # Errors
///
/// Every refusal, in path order.
pub fn host_plan<S, N, X, E, F>(
    resolution: &Resolution<S, N, X>,
    tree: &PlacedTree<S, N>,
    host: &Platform,
    omit: &[Omit],
    artifact: F,
) -> Result<InstallPlan, Vec<HostRefusal<S, N, E>>>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
    F: Fn(&InstanceId<S, N>, &Manifest<S, N, X>) -> Result<Artifact, E>,
{
    let copies = tree.by_path();
    let edges = flow_edges(resolution, &copies);
    let flags = flags_over(&copies, &edges);
    let off_host = |id: &InstanceId<S, N>| {
        resolution.instances.get(id).is_some_and(|instance| {
            let axes = &instance.manifest.platform;
            !host.matches_axes(&axes.os, &axes.cpu, &axes.libc)
        })
    };
    let mut inert: BTreeSet<&str> = BTreeSet::new();
    let mut refusals = Vec::new();
    for (path, id) in &copies {
        let f = flags[path];
        if !f.optional && !f.omitted_under(omit) && off_host(id) {
            refusals.push(HostRefusal::PlatformRequired {
                path: InstallPath::new(*path),
                instance: (*id).clone(),
            });
        }
        if f.optional && !inert.contains(path) && off_host(id) {
            inert.extend(optional_set(path, &edges, &inert));
        }
    }

    let mut plan = InstallPlan::default();
    for (path, id) in &copies {
        if flags[path].omitted_under(omit) {
            continue;
        }
        if inert.contains(path) {
            plan.skipped.push(InstallPath::new(*path));
            continue;
        }
        let Some(instance) = resolution.instances.get(*id) else {
            continue;
        };
        match artifact(id, &instance.manifest) {
            Ok(found) => {
                if found.has_install_script {
                    plan.skipped_scripts.push(InstallPath::new(*path));
                }
                plan.fetch_set
                    .entry(found.content_hash.clone())
                    .or_insert(FetchInfo {
                        resolved: found.resolved,
                    });
                plan.placements.push(PackagePlacement {
                    path: InstallPath::new(*path),
                    version: Some(id.version.to_string()),
                    integrity: found.content_hash,
                    bins: instance.manifest.bins.clone(),
                });
            }
            Err(error) => refusals.push(HostRefusal::Artifact {
                path: InstallPath::new(*path),
                instance: (*id).clone(),
                error,
            }),
        }
    }
    if !refusals.is_empty() {
        return Err(refusals);
    }
    plan.placements.sort_by_key(|p| p.path.depth());
    Ok(plan)
}

/// arborist's `optionalSet` for the copy at `start`: it, each dependent
/// reaching the set through a non-optional edge, then what only the set
/// reaches (`gatherDepSet`, ignoring edges from `inert` copies).
fn optional_set<'a>(
    start: &'a str,
    edges: &[FlowEdge<'a>],
    inert: &BTreeSet<&str>,
) -> Vec<&'a str> {
    let mut set: Vec<&str> = vec![start];
    let mut index = 0;
    while let Some(&node) = set.get(index) {
        index += 1;
        // The root is never optional, so it never joins (arborist reaches it
        // only through an edge that would make the copy required).
        for edge in edges.iter().filter(|e| e.to == node && !e.optional) {
            if !edge.from.is_empty() && !set.contains(&edge.from) {
                set.push(edge.from);
            }
        }
    }
    let boundary: BTreeSet<&str> = set.iter().copied().collect();
    let counts = |edge: &FlowEdge<'_>| !boundary.contains(edge.to) && !inert.contains(edge.from);
    let mut deps: Vec<&str> = set;
    let mut index = 0;
    while let Some(&node) = deps.get(index) {
        index += 1;
        for edge in edges.iter().filter(|e| e.from == node && counts(e)) {
            if !deps.contains(&edge.to) {
                deps.push(edge.to);
            }
        }
    }
    let mut changed = true;
    while changed && !deps.is_empty() {
        changed = false;
        let kept: Vec<&str> = deps
            .iter()
            .copied()
            .filter(|dep| {
                !edges
                    .iter()
                    .any(|e| e.to == *dep && !deps.contains(&e.from) && counts(e))
            })
            .collect();
        if kept.len() != deps.len() {
            changed = true;
            deps = kept;
        }
    }
    deps.retain(|path| !path.is_empty());
    deps
}
