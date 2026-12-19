//! The invariants a settled graph keeps, checked from the outside: the
//! tests run it on every resolution, and the resolution gate's `resolve`
//! example (in `fuz_npm`) on every tree it resolves.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{
    Absence, DepClass, Dependency, DropReason, EdgeMap, EdgeTarget, InstanceId, Requirer,
    Resolution, ResolveInput, Spec,
};
use super::scheme::{Slot, VersionScheme};

/// One broken invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvariantViolation<S: VersionScheme, N> {
    /// An edge's target is not in the graph, or names another package.
    MissingInstance {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// The package the edge requires.
        name: N,
        /// The target it names.
        target: InstanceId<S, N>,
    },
    /// An edge's target doesn't satisfy the declared range, or the
    /// dependency declares no range.
    Unsatisfied {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// The target.
        target: InstanceId<S, N>,
    },
    /// A declared dependency with no edge, or a non-optional one whose edge
    /// has no instance.
    MissingEdge {
        /// The dependency's requirer.
        requirer: Requirer<S, N>,
        /// The dependency's class.
        class: DepClass,
        /// The package it requires.
        name: N,
    },
    /// An edge whose copy of the spec isn't the declared one.
    SpecMismatch {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// The package the edge requires.
        name: N,
    },
    /// An edge the requirer doesn't declare.
    UndeclaredEdge {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// The package the edge names.
        name: N,
    },
    /// An absent edge whose reason the graph contradicts: never required
    /// while the name has an instance, unsatisfied while a selected
    /// instance satisfies it or with the wrong instances named, dropped on
    /// a dependency that isn't optional or for a reason its spec doesn't
    /// give, or any absence on a class it can't apply to.
    WrongAbsence {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The edge's class.
        class: DepClass,
        /// The package the edge requires.
        name: N,
    },
    /// Several instances of a package the policy allows one.
    SeveralInstances {
        /// The package.
        name: N,
        /// Its versions.
        versions: Vec<S::Version>,
    },
    /// One of several instances of a package with an allowance that sits
    /// in none of its slots.
    OutsideSlots {
        /// The instance.
        instance: InstanceId<S, N>,
    },
    /// Two instances in one slot.
    SharedSlot {
        /// The package.
        name: N,
        /// The slot.
        slot: Slot<S>,
        /// The versions sharing it.
        versions: Vec<S::Version>,
    },
    /// An instance the root doesn't reach.
    Unreachable {
        /// The instance.
        instance: InstanceId<S, N>,
    },
}

/// Check `resolution` against the input it was resolved from.
///
/// Each requirer (the root with every class, an instance without dev) has
/// exactly one edge per declared dependency with a valid name, keyed by
/// class and name, carrying the declared spec, and no other. An edge to an
/// instance names one in the
/// graph, of that package, satisfying the **declared** range. A
/// non-optional dependency's edge has an instance. An absent edge's reason
/// holds: never required means the package has no instance; unsatisfied
/// (an optional peer) names exactly the package's instances, none of which
/// satisfies the declared range; dropped is on an optional dependency,
/// for a reason of its spec's kind.
/// A package with one instance may sit outside an allowance (it carries
/// the unused-allowance note); with two or more, it has an allowance and
/// each instance sits in its own allowed slot. The root reaches every
/// instance.
///
/// Not checked: that the selection is the one the candidate order picks,
/// or that a dropped optional dependency had no satisfying version; those
/// need the source.
///
/// # Errors
///
/// Every violation found, in the graph's order.
pub fn check_invariants<S, N, X, P>(
    input: &ResolveInput<S, N, X, P>,
    resolution: &Resolution<S, N, X>,
) -> Result<(), Vec<InvariantViolation<S, N>>>
where
    S: VersionScheme,
    N: Ord + Clone,
{
    let mut violations = Vec::new();
    let mut by_name: BTreeMap<&N, Vec<&InstanceId<S, N>>> = BTreeMap::new();
    for instance in resolution.instances.keys() {
        by_name.entry(&instance.name).or_default().push(instance);
    }
    let graph = Graph {
        resolution,
        by_name: &by_name,
    };
    graph.check_edges(
        &Requirer::Root,
        &input.root,
        &resolution.root,
        true,
        &mut violations,
    );
    for (instance, node) in &resolution.instances {
        graph.check_edges(
            &Requirer::Instance(instance.clone()),
            &node.manifest.deps,
            &node.edges,
            false,
            &mut violations,
        );
    }

    for (name, instances) in &by_name {
        if instances.len() < 2 {
            continue;
        }
        let Some(slots) = input.policy.slots(name) else {
            violations.push(InvariantViolation::SeveralInstances {
                name: (*name).clone(),
                versions: instances.iter().map(|i| i.version.clone()).collect(),
            });
            continue;
        };
        let mut in_slot: BTreeMap<&Slot<S>, Vec<S::Version>> = BTreeMap::new();
        for instance in instances {
            match slots.iter().find(|s| s.contains(&instance.version)) {
                Some(slot) => in_slot
                    .entry(slot)
                    .or_default()
                    .push(instance.version.clone()),
                None => violations.push(InvariantViolation::OutsideSlots {
                    instance: (*instance).clone(),
                }),
            }
        }
        for (slot, versions) in in_slot {
            if versions.len() > 1 {
                violations.push(InvariantViolation::SharedSlot {
                    name: (*name).clone(),
                    slot: slot.clone(),
                    versions,
                });
            }
        }
    }

    let mut reached = BTreeSet::new();
    let mut queue: Vec<&EdgeMap<S, N>> = vec![&resolution.root];
    while let Some(edges) = queue.pop() {
        for edge in edges.values().flat_map(BTreeMap::values) {
            if let EdgeTarget::Instance(target) = &edge.target
                && let Some(node) = resolution.instances.get(target)
                && reached.insert(target)
            {
                queue.push(&node.edges);
            }
        }
    }
    for instance in resolution.instances.keys() {
        if !reached.contains(instance) {
            violations.push(InvariantViolation::Unreachable {
                instance: instance.clone(),
            });
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// The graph an edge check reads: the instances, by name too.
struct Graph<'a, S: VersionScheme, N, X> {
    resolution: &'a Resolution<S, N, X>,
    by_name: &'a BTreeMap<&'a N, Vec<&'a InstanceId<S, N>>>,
}

impl<S: VersionScheme, N: Ord + Clone, X> Graph<'_, S, N, X> {
    /// One requirer's edges against its declared dependencies.
    fn check_edges(
        &self,
        requirer: &Requirer<S, N>,
        deps: &[Dependency<S, N>],
        edges: &EdgeMap<S, N>,
        root: bool,
        violations: &mut Vec<InvariantViolation<S, N>>,
    ) {
        let mut declared: BTreeMap<(DepClass, &N), &Spec<S>> = BTreeMap::new();
        for dep in deps {
            if let Dependency::Edge { name, class, spec } = dep
                && (root || *class != DepClass::Dev)
            {
                declared.insert((*class, name), spec);
            }
        }
        for (&(class, name), spec) in &declared {
            let violation = |kind: fn(Requirer<S, N>, DepClass, N) -> InvariantViolation<S, N>| {
                kind(requirer.clone(), class, name.clone())
            };
            let Some(edge) = edges.get(&class).and_then(|e| e.get(name)) else {
                violations.push(violation(missing_edge));
                continue;
            };
            if !same_spec(&edge.spec, spec) {
                violations.push(violation(spec_mismatch));
            }
            let required = match class {
                DepClass::Prod | DepClass::Peer | DepClass::Dev => true,
                DepClass::Optional | DepClass::OptionalPeer => false,
            };
            let instances = self.by_name.get(name).map_or(&[][..], Vec::as_slice);
            let satisfies = |version: &S::Version| match spec {
                Spec::Range(range) => S::satisfies(range, version),
                _ => false,
            };
            match &edge.target {
                EdgeTarget::Instance(target) => {
                    if target.name != *name || !self.resolution.instances.contains_key(target) {
                        violations.push(InvariantViolation::MissingInstance {
                            requirer: requirer.clone(),
                            class,
                            name: name.clone(),
                            target: target.clone(),
                        });
                    }
                    if !satisfies(&target.version) {
                        violations.push(InvariantViolation::Unsatisfied {
                            requirer: requirer.clone(),
                            class,
                            target: target.clone(),
                        });
                    }
                }
                EdgeTarget::Absent(_) if required => violations.push(violation(missing_edge)),
                EdgeTarget::Absent(absence) => {
                    let holds = match absence {
                        Absence::NotRequired => {
                            class == DepClass::OptionalPeer && instances.is_empty()
                        }
                        Absence::Unsatisfied { selected } => {
                            let mut named: Vec<&InstanceId<S, N>> = selected.iter().collect();
                            named.sort();
                            class == DepClass::OptionalPeer
                                && !instances.is_empty()
                                && named == instances
                                && !instances.iter().any(|i| satisfies(&i.version))
                        }
                        Absence::Dropped(reason) => {
                            class == DepClass::Optional
                                && matches!(
                                    (reason, spec),
                                    (DropReason::NotRegistry { .. }, Spec::NotRegistry { .. })
                                        | (DropReason::InvalidRange { .. }, Spec::Invalid { .. })
                                        | (DropReason::NoVersion { .. }, Spec::Range(_))
                                )
                        }
                    };
                    if !holds {
                        violations.push(violation(wrong_absence));
                    }
                }
            }
        }
        for (class, by_name) in edges {
            for name in by_name.keys() {
                if !declared.contains_key(&(*class, name)) {
                    violations.push(InvariantViolation::UndeclaredEdge {
                        requirer: requirer.clone(),
                        class: *class,
                        name: name.clone(),
                    });
                }
            }
        }
    }
}

/// Whether an edge's spec is the declared one. A scheme's range has no
/// `Eq`, so ranges compare by their text, which a copy keeps.
fn same_spec<S: VersionScheme>(a: &Spec<S>, b: &Spec<S>) -> bool {
    match (a, b) {
        (Spec::Range(a), Spec::Range(b)) => a.to_string() == b.to_string(),
        (Spec::NotRegistry { spec: a }, Spec::NotRegistry { spec: b })
        | (Spec::Tag { tag: a }, Spec::Tag { tag: b }) => a == b,
        (
            Spec::Invalid {
                spec: a,
                strictness: sa,
                ..
            },
            Spec::Invalid {
                spec: b,
                strictness: sb,
                ..
            },
        ) => a == b && sa == sb,
        _ => false,
    }
}

const fn spec_mismatch<S: VersionScheme, N>(
    requirer: Requirer<S, N>,
    class: DepClass,
    name: N,
) -> InvariantViolation<S, N> {
    InvariantViolation::SpecMismatch {
        requirer,
        class,
        name,
    }
}

const fn missing_edge<S: VersionScheme, N>(
    requirer: Requirer<S, N>,
    class: DepClass,
    name: N,
) -> InvariantViolation<S, N> {
    InvariantViolation::MissingEdge {
        requirer,
        class,
        name,
    }
}

const fn wrong_absence<S: VersionScheme, N>(
    requirer: Requirer<S, N>,
    class: DepClass,
    name: N,
) -> InvariantViolation<S, N> {
    InvariantViolation::WrongAbsence {
        requirer,
        class,
        name,
    }
}
