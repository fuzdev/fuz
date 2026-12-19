//! The placement check: a placed tree held to the graph it was placed from,
//! by Node's resolution alone, independent of how the placer chose.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;

use crate::entry::InstallPath;
use crate::resolve::{
    Absence, DepClass, EdgeMap, EdgeTarget, InstanceId, Resolution, VersionScheme,
};

use super::tree::{PlacedTree, child_path, node_resolve, parent_path};

/// One way a placed tree breaks its graph.
///
/// A dependent is named by its path: `""` for the root project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlacementViolation<S: VersionScheme, N> {
    /// A path no copy of the instance can sit at: not
    /// `<parent>/node_modules/<name>` for the instance's name.
    BadPath {
        /// The path.
        path: InstallPath,
        /// The instance placed there.
        instance: InstanceId<S, N>,
    },
    /// A nested copy whose enclosing package has no copy.
    Orphan {
        /// The path.
        path: InstallPath,
    },
    /// Two or more instances at one path.
    SharedPath {
        /// The path.
        path: InstallPath,
        /// Every instance placed there, in the tree's order.
        instances: Vec<InstanceId<S, N>>,
    },
    /// A copy of an instance the graph doesn't hold.
    UnknownInstance {
        /// The path.
        path: InstallPath,
        /// The instance.
        instance: InstanceId<S, N>,
    },
    /// An instance with no copy.
    Unplaced {
        /// The instance.
        instance: InstanceId<S, N>,
    },
    /// A dependent whose Node resolution of an edge's name doesn't reach
    /// the edge's target.
    WrongTarget {
        /// The dependent.
        dependent: InstallPath,
        /// The edge's class.
        class: DepClass,
        /// The edge's target.
        target: InstanceId<S, N>,
        /// What the resolution reaches instead, if anything.
        reached: Option<InstanceId<S, N>>,
    },
    /// The requirer of an unsatisfied optional peer that reaches a copy of
    /// the name.
    ReachesHidden {
        /// The requirer.
        dependent: InstallPath,
        /// The copy it reaches.
        reached: InstanceId<S, N>,
        /// Where.
        path: InstallPath,
    },
    /// A peer reached as its requirer's own child: a peer sits beside its
    /// requirer, so the requirer's dependents share it (npm reads one
    /// under the requirer as a problem edge, `PEER LOCAL`, and places it
    /// again).
    PeerLocal {
        /// The requirer.
        dependent: InstallPath,
        /// The peer's path.
        path: InstallPath,
    },
    /// A copy no dependent reaches as an edge's target.
    Unreached {
        /// The path.
        path: InstallPath,
        /// The instance.
        instance: InstanceId<S, N>,
    },
    /// A copy reached only through optional peers' edges: npm reads it as
    /// extraneous, and `npm ci` leaves it out.
    OptionalPeerOnly {
        /// The path.
        path: InstallPath,
        /// The instance.
        instance: InstanceId<S, N>,
    },
}

/// Check `tree` against `resolution`, the graph it was placed from.
///
/// From every dependent (the root with every class, each copy with its
/// instance's edges), Node's resolution of each edge's name (its own
/// `node_modules`, then each enclosing package's, up to the root's)
/// reaches a copy of exactly the edge's target, and a peer's is not the
/// requirer's own child; the requirer of an unsatisfied optional peer
/// reaches no copy of the name; every instance has a copy, and every copy
/// is of an instance in the graph, at a well-formed path under a placed
/// package, alone on its path, and reached as a target from the root,
/// directly or through reached copies, by some path with no optional
/// peer's edge on it (npm calls a copy only optional peers keep
/// extraneous, and `npm ci` leaves it out). As npm's flags walk the tree,
/// a dropped optional dependency that resolves to a copy reaches it too.
///
/// # Errors
///
/// Every violation found: paths first in the tree's order, then the
/// instances, then each dependent's edges in path order.
pub fn check_placement<S, N, X>(
    resolution: &Resolution<S, N, X>,
    tree: &PlacedTree<S, N>,
) -> Result<(), Vec<PlacementViolation<S, N>>>
where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    let mut violations = Vec::new();
    let mut at_path: BTreeMap<&str, Vec<&InstanceId<S, N>>> = BTreeMap::new();
    for copy in &tree.copies {
        at_path
            .entry(copy.path.as_str())
            .or_default()
            .push(&copy.instance);
    }
    for (path, instances) in &at_path {
        if instances.len() > 1 {
            violations.push(PlacementViolation::SharedPath {
                path: InstallPath::new(*path),
                instances: instances.iter().map(|i| (*i).clone()).collect(),
            });
        }
    }
    let copies = tree.by_path();
    for copy in &tree.copies {
        let path = copy.path.as_str();
        let name = copy.instance.name.to_string();
        match parent_path(path) {
            Some(parent) if child_path(parent, &name) == path => {
                if !parent.is_empty() && !copies.contains_key(parent) {
                    violations.push(PlacementViolation::Orphan {
                        path: copy.path.clone(),
                    });
                }
            }
            _ => violations.push(PlacementViolation::BadPath {
                path: copy.path.clone(),
                instance: copy.instance.clone(),
            }),
        }
        if !resolution.instances.contains_key(&copy.instance) {
            violations.push(PlacementViolation::UnknownInstance {
                path: copy.path.clone(),
                instance: copy.instance.clone(),
            });
        }
    }
    let placed: BTreeSet<&InstanceId<S, N>> = copies.values().copied().collect();
    for instance in resolution.instances.keys() {
        if !placed.contains(instance) {
            violations.push(PlacementViolation::Unplaced {
                instance: instance.clone(),
            });
        }
    }

    // Each dependent's reached targets, then what the root reaches through
    // them: a copy only copies the root doesn't reach reach (an orphan
    // cycle) is unreached too. A copy the root reaches only through an
    // optional peer's edge somewhere on the way is extraneous to npm.
    let mut targets: BTreeMap<&str, Vec<(&str, bool)>> = BTreeMap::new();
    let mut found = Vec::new();
    check_dependent("", &resolution.root, &copies, &mut found, &mut violations);
    targets.insert("", std::mem::take(&mut found));
    for (path, instance) in &copies {
        if let Some(node) = resolution.instances.get(*instance) {
            check_dependent(path, &node.edges, &copies, &mut found, &mut violations);
            targets.insert(path, std::mem::take(&mut found));
        }
    }
    let from_root = |follow: &dyn Fn(bool) -> bool| {
        let mut reached: BTreeSet<&str> = BTreeSet::new();
        let mut queue = vec![""];
        while let Some(from) = queue.pop() {
            for (path, optional_peer) in targets.get(from).into_iter().flatten() {
                if follow(*optional_peer) && reached.insert(path) {
                    queue.push(path);
                }
            }
        }
        reached
    };
    let reached = from_root(&|_| true);
    let kept = from_root(&|optional_peer| !optional_peer);
    for (path, instance) in &copies {
        if !reached.contains(path) {
            violations.push(PlacementViolation::Unreached {
                path: InstallPath::new(*path),
                instance: (*instance).clone(),
            });
        } else if !kept.contains(path) {
            violations.push(PlacementViolation::OptionalPeerOnly {
                path: InstallPath::new(*path),
                instance: (*instance).clone(),
            });
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// One dependent's edges, resolved from `from`, each copy it reaches
/// pushed to `reached` (an edge's target, or the copy a dropped optional
/// dependency resolves to), with whether through an optional peer's edge.
fn check_dependent<'a, S, N>(
    from: &str,
    edges: &EdgeMap<S, N>,
    copies: &BTreeMap<&'a str, &'a InstanceId<S, N>>,
    reached: &mut Vec<(&'a str, bool)>,
    violations: &mut Vec<PlacementViolation<S, N>>,
) where
    S: VersionScheme,
    N: Ord + Clone + Display,
{
    for (class, by_name) in edges {
        for (name, edge) in by_name {
            let found = node_resolve(copies, from, &name.to_string());
            match &edge.target {
                EdgeTarget::Instance(target) => match found {
                    Some((path, copy)) if *copy == target => {
                        reached.push((path, *class == DepClass::OptionalPeer));
                        let peer = matches!(class, DepClass::Peer | DepClass::OptionalPeer);
                        if peer && !from.is_empty() && parent_path(path) == Some(from) {
                            violations.push(PlacementViolation::PeerLocal {
                                dependent: InstallPath::new(from),
                                path: InstallPath::new(path),
                            });
                        }
                    }
                    _ => violations.push(PlacementViolation::WrongTarget {
                        dependent: InstallPath::new(from),
                        class: *class,
                        target: target.clone(),
                        reached: found.map(|(_, copy)| (*copy).clone()),
                    }),
                },
                EdgeTarget::Absent(Absence::Unsatisfied { .. }) => {
                    if let Some((path, copy)) = found {
                        violations.push(PlacementViolation::ReachesHidden {
                            dependent: InstallPath::new(from),
                            reached: (*copy).clone(),
                            path: InstallPath::new(path),
                        });
                    }
                }
                // A dropped optional dependency that resolves to a copy is
                // still an edge to it for npm's flags (arborist's
                // calcDepFlags walks every edge that resolves), so it keeps
                // the copy as any but an optional peer's does.
                EdgeTarget::Absent(Absence::Dropped(_)) => {
                    if let Some((path, _)) = found {
                        reached.push((path, false));
                    }
                }
                EdgeTarget::Absent(_) => {}
            }
        }
    }
}

impl<S: VersionScheme, N: Display> Display for PlacementViolation<S, N> {
    /// One line, the paths and names as the tree holds them (unescaped: a
    /// caller rendering for a person escapes the line).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let who = |path: &InstallPath| {
            if path.is_root() {
                "the root".to_string()
            } else {
                path.as_str().to_string()
            }
        };
        match self {
            Self::BadPath { path, instance } => {
                write!(
                    f,
                    "{instance} at {}: not a path for its name",
                    path.as_str()
                )
            }
            Self::Orphan { path } => {
                write!(f, "{}: its enclosing package has no copy", path.as_str())
            }
            Self::SharedPath { path, instances } => {
                let names: Vec<String> = instances.iter().map(ToString::to_string).collect();
                write!(f, "{}: holds {}", path.as_str(), names.join(" and "))
            }
            Self::UnknownInstance { path, instance } => {
                write!(f, "{instance} at {}: not in the graph", path.as_str())
            }
            Self::Unplaced { instance } => write!(f, "{instance}: no copy placed"),
            Self::WrongTarget {
                dependent,
                target,
                reached,
                ..
            } => match reached {
                Some(reached) => write!(f, "{} reaches {reached}, not {target}", who(dependent)),
                None => write!(f, "{} reaches no copy of {target}", who(dependent)),
            },
            Self::ReachesHidden {
                dependent,
                reached,
                path,
            } => write!(
                f,
                "{} reaches {reached} at {}, though its optional peer range excludes it",
                who(dependent),
                path.as_str()
            ),
            Self::PeerLocal { dependent, path } => write!(
                f,
                "{} reaches its peer {} as its own child",
                who(dependent),
                path.as_str()
            ),
            Self::Unreached { path, instance } => {
                write!(
                    f,
                    "{instance} at {}: no dependent reaches it",
                    path.as_str()
                )
            }
            Self::OptionalPeerOnly { path, instance } => {
                write!(
                    f,
                    "{instance} at {}: only optional peers reach it",
                    path.as_str()
                )
            }
        }
    }
}
