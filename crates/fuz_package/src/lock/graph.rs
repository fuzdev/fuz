//! A lock and a settled graph, each from the other: the writer's slots,
//! the derivation of every edge's target from ranges, instances and slots,
//! the checks a derived graph passes, and the lock as the resolver's
//! preference.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Display};
use std::sync::Arc;
use std::time::SystemTime;

use fuz_sys::text::escape_untrusted;

use crate::resolve::{
    Absence, Cooldown, DepClass, Dependency, DropReason, EdgeMap, EdgeTarget, Instance, InstanceId,
    InvariantViolation, LockedManifest, LockedVersion, Manifest, Origin, Policy, Preference,
    Requirer, Resolution, ResolveInput, ResolvedEdge, Routes, Slot, Spec, Strictness,
    VersionScheme, check_invariants,
};

use super::schema::{DependencyMaps, Lock, LockArm, LockEntry, LockKey, LockRoot};
use crate::place::placement_refusals;

type Sc<A> = <A as LockArm>::Scheme;
type Nm<A> = <A as LockArm>::Name;
type Ver<A> = <Sc<A> as VersionScheme>::Version;
/// A graph as an arm's types spell it.
pub type LockResolution<A> = Resolution<Sc<A>, Nm<A>, <A as LockArm>::Extra>;
/// Edges that broke, by requirer and name as declared.
type Broken<A> = BTreeSet<(Requirer<Sc<A>, Nm<A>>, String)>;

/// An instance of a name with two or more instances in the graph that sits
/// in none of the policy's slots: the graph broke its own invariants
/// (`check_invariants` refuses it), so no lock is written from it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} sits in no slot the policy allows", escape_untrusted(.instance))]
pub struct OutsideSlots {
    /// The instance, `name@version`.
    pub instance: String,
}

/// The lock a settled graph writes.
///
/// Every instance's entry comes from its manifest ([`LockArm::entry`]),
/// `root` as given (the root file's maps and the arm's root fields), and a
/// slot goes on every edge — the root's and each instance's — to a name with
/// two or more instances: the policy slot its target sits in, so the lock
/// reads back to the same targets. No projections.
///
/// # Errors
///
/// [`OutsideSlots`] for such a target in no slot.
pub fn lock_from_resolution<A: LockArm, P>(
    resolution: &LockResolution<A>,
    mut root: LockRoot<A>,
    policy: &Policy<Sc<A>, Nm<A>, P>,
) -> Result<Lock<A>, OutsideSlots> {
    let mut count: BTreeMap<&Nm<A>, usize> = BTreeMap::new();
    for id in resolution.instances.keys() {
        *count.entry(&id.name).or_default() += 1;
    }
    let slots =
        |edges: &EdgeMap<Sc<A>, Nm<A>>| -> Result<BTreeMap<String, Slot<Sc<A>>>, OutsideSlots> {
            let mut out = BTreeMap::new();
            for edge in edges.values().flat_map(BTreeMap::values) {
                let EdgeTarget::Instance(target) = &edge.target else {
                    continue;
                };
                if count.get(&target.name).copied().unwrap_or_default() < 2 {
                    continue;
                }
                let slot = policy
                    .slots(&target.name)
                    .and_then(|slots| slots.iter().find(|s| s.contains(&target.version)))
                    .ok_or_else(|| OutsideSlots {
                        instance: target.to_string(),
                    })?;
                out.insert(target.name.to_string(), slot.clone());
            }
            Ok(out)
        };
    root.slots = slots(&resolution.root)?;
    let mut packages = BTreeMap::new();
    for (id, instance) in &resolution.instances {
        let mut entry = A::entry(&instance.manifest);
        entry.slots = slots(&instance.edges)?;
        packages.insert(id.clone(), entry);
    }
    Ok(Lock {
        packages,
        root,
        projections: BTreeMap::new(),
    })
}

/// Prefer `lock` in `input`.
///
/// Its versions become the preference, every instance kept with the
/// manifest the lock carries ([`LockedManifest::Held`]), so keeping it
/// reads nothing; its slots become the routes, so each edge to a name with
/// several instances keeps the slot the lock gave it
/// ([`ResolveInput::routes`]).
pub fn prefer_lock<A: LockArm, P>(
    input: &mut ResolveInput<Sc<A>, Nm<A>, A::Extra, P>,
    lock: &Lock<A>,
) {
    let mut preference: Preference<Sc<A>, Nm<A>, A::Extra> = BTreeMap::new();
    for (id, entry) in &lock.packages {
        preference
            .entry(id.name.clone())
            .or_default()
            .push(LockedVersion {
                version: id.version.clone(),
                manifest: LockedManifest::Held(Arc::new(entry_manifest(entry))),
            });
    }
    let names: BTreeMap<String, &Nm<A>> = lock
        .packages
        .keys()
        .map(|id| (id.name.to_string(), &id.name))
        .collect();
    let mut routes: Routes<Sc<A>, Nm<A>> = BTreeMap::new();
    let requirers = std::iter::once((Requirer::Root, &lock.root.slots)).chain(
        lock.packages
            .iter()
            .map(|(id, entry)| (Requirer::Instance(id.clone()), &entry.slots)),
    );
    for (requirer, slots) in requirers {
        for (name, slot) in slots {
            if let Some(name) = names.get(name) {
                routes
                    .entry((*name).clone())
                    .or_default()
                    .insert(requirer.clone(), slot.clone());
            }
        }
    }
    input.preference = preference;
    input.routes = routes;
}

/// The resolver manifest an entry carries.
#[must_use]
pub fn entry_manifest<A: LockArm>(entry: &LockEntry<A>) -> Manifest<Sc<A>, Nm<A>, A::Extra> {
    Manifest {
        deps: A::dependencies(&entry.maps, &entry.extra),
        platform: entry.platform.clone(),
        bins: entry.bin.clone(),
        extra: A::extra(entry),
    }
}

/// One way a lock that parses contradicts itself: an edge its ranges,
/// instances and slots give no target, a slot that names nothing, or an
/// instance nothing reaches.
///
/// Names and specs are kept as the lock writes them; [`LockViolation::line`]
/// renders one, escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockViolation<S: VersionScheme, N> {
    /// A required edge to a name the lock holds no version of.
    NoInstance {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The name, as declared.
        name: String,
        /// The spec, as declared.
        spec: String,
    },
    /// An edge whose one candidate doesn't satisfy its spec.
    NotSatisfied {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The spec, as declared.
        spec: String,
        /// The candidate.
        target: InstanceId<S, N>,
    },
    /// An edge to a name with two or more instances that names no slot.
    MissingSlot {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The name.
        name: N,
        /// The spec, as declared.
        spec: String,
        /// Every version of the name.
        versions: Vec<S::Version>,
    },
    /// A slot none of the name's versions sits in.
    SlotMatchesNone {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The name.
        name: N,
        /// The slot.
        slot: Slot<S>,
        /// Every version of the name.
        versions: Vec<S::Version>,
    },
    /// A slot two or more of the name's versions sit in.
    SlotMatchesSeveral {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The name.
        name: N,
        /// The slot.
        slot: Slot<S>,
        /// The versions in it.
        versions: Vec<S::Version>,
    },
    /// A slot on an edge to a name with fewer than two instances.
    StraySlot {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The name.
        name: N,
        /// The slot.
        slot: Slot<S>,
        /// How many instances the name has (0 or 1).
        count: usize,
    },
    /// A slot for a name the requirer has no edge to.
    SlotWithoutDependency {
        /// The requirer.
        requirer: Requirer<S, N>,
        /// The name, as the slot names it.
        name: String,
    },
    /// One instance named by two slot texts.
    TwoSlots {
        /// The instance.
        instance: InstanceId<S, N>,
        /// The lower slot.
        first: Slot<S>,
        /// The higher slot.
        second: Slot<S>,
    },
    /// A required peer to a name with two or more instances: it needs the
    /// one instance its requirer's other requirers share.
    PeerNeedsOne {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The name.
        name: N,
        /// The spec, as declared.
        spec: String,
        /// Every version of the name.
        versions: Vec<S::Version>,
    },
    /// An optional peer two or more of the name's versions satisfy, or one
    /// with no slot to say which.
    OptionalPeerAmbiguous {
        /// The edge's requirer.
        requirer: Requirer<S, N>,
        /// The name.
        name: N,
        /// The spec, as declared.
        spec: String,
        /// The versions that satisfy it.
        matching: Vec<S::Version>,
        /// Whether the edge names a slot.
        slotted: bool,
    },
    /// An instance nothing reaches from the root.
    Unreachable {
        /// The instance.
        instance: InstanceId<S, N>,
    },
    /// A broken invariant the derivation doesn't name itself. Unreachable
    /// by construction: [`derive_graph`] copies each declared spec onto
    /// its edge, targets only the lock's instances of the edge's name that
    /// satisfy its range (in its slot, when it names one), and writes only
    /// the absences the resolver writes for the edge's class and spec, so
    /// what `check_invariants` could still find is a slot or reachability
    /// fault, which the lines above name. Kept, with a plain text, so a
    /// derivation bug reports rather than passes.
    Invariant(InvariantViolation<S, N>),
    /// A graph no `node_modules` tree holds (a hand edit can encode one the
    /// resolver refuses): the arm's text for the placement refusal
    /// ([`LockArm::placement_text`]), already escaped.
    Placement {
        /// The text.
        text: String,
    },
}

/// A name, escaped.
fn e(text: &str) -> String {
    escape_untrusted(text)
}

/// A spec as written, escaped; the empty spec as `""`.
fn spec_text(spec: &str) -> String {
    if spec.is_empty() {
        "\"\"".to_string()
    } else {
        e(spec)
    }
}

/// Versions as a list, `1.0.0, 2.0.0`.
fn version_list<V: Display>(versions: &[V]) -> String {
    versions
        .iter()
        .map(|v| e(&v.to_string()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Versions as `a and b`, or `a, b and c`.
fn version_and<V: Display>(versions: &[V]) -> String {
    let texts: Vec<String> = versions.iter().map(|v| e(&v.to_string())).collect();
    match texts.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

impl<S: VersionScheme, N: Display + fmt::Debug> LockViolation<S, N> {
    /// The violation's line, for a lock of `tool` whose root is
    /// `root_file`.
    #[must_use]
    pub fn line(&self, tool: &str, root_file: &str) -> String {
        let who = |requirer: &Requirer<S, N>| match requirer {
            Requirer::Root => root_file.to_string(),
            Requirer::Instance(id) => e(&id.to_string()),
        };
        match self {
            Self::NoInstance {
                requirer,
                name,
                spec,
            } => format!(
                "{} depends on {} {}, and {tool}.lock holds no version of {}",
                who(requirer),
                e(name),
                spec_text(spec),
                e(name)
            ),
            Self::NotSatisfied {
                requirer,
                spec,
                target,
            } => format!(
                "{} depends on {} {}, which {} does not satisfy",
                who(requirer),
                e(&target.name.to_string()),
                spec_text(spec),
                e(&target.to_string())
            ),
            Self::MissingSlot {
                requirer,
                name,
                spec,
                versions,
            } => format!(
                "{} depends on {} {}, and {tool}.lock holds {} versions of {} ({}); the edge names no slot",
                who(requirer),
                e(&name.to_string()),
                spec_text(spec),
                versions.len(),
                e(&name.to_string()),
                version_list(versions)
            ),
            Self::SlotMatchesNone {
                requirer,
                name,
                slot,
                versions,
            } => format!(
                "{}'s edge to {} names slot \"{}\", which none of {}'s versions ({}) sits in",
                who(requirer),
                e(&name.to_string()),
                e(&slot.to_string()),
                e(&name.to_string()),
                version_list(versions)
            ),
            Self::SlotMatchesSeveral {
                requirer,
                name,
                slot,
                versions,
            } => format!(
                "{}'s edge to {} names slot \"{}\", which {} {} sit in",
                who(requirer),
                e(&name.to_string()),
                e(&slot.to_string()),
                version_and(versions),
                if versions.len() == 2 { "both" } else { "all" }
            ),
            Self::StraySlot {
                requirer,
                name,
                slot,
                count,
            } => format!(
                "{}'s edge to {} names slot \"{}\", and {tool}.lock holds {} version of {}",
                who(requirer),
                e(&name.to_string()),
                e(&slot.to_string()),
                if *count == 0 { "no" } else { "one" },
                e(&name.to_string())
            ),
            Self::SlotWithoutDependency { requirer, name } => format!(
                "{} names a slot for {}, which it does not depend on",
                who(requirer),
                e(name)
            ),
            Self::TwoSlots {
                instance,
                first,
                second,
            } => format!(
                "{} is named by two slots (\"{}\", \"{}\")",
                e(&instance.to_string()),
                e(&first.to_string()),
                e(&second.to_string())
            ),
            Self::PeerNeedsOne {
                requirer,
                name,
                spec,
                versions,
            } => format!(
                "{}'s peer {} {} needs the one {}, and {tool}.lock holds {} versions ({})",
                who(requirer),
                e(&name.to_string()),
                spec_text(spec),
                e(&name.to_string()),
                versions.len(),
                version_list(versions)
            ),
            Self::OptionalPeerAmbiguous {
                requirer,
                name,
                spec,
                matching,
                slotted,
            } => format!(
                "{}'s optional peer {} {} matches {} of {tool}.lock's versions ({}){}",
                who(requirer),
                e(&name.to_string()),
                spec_text(spec),
                matching.len(),
                version_list(matching),
                if *slotted {
                    ""
                } else {
                    "; the edge names no slot"
                }
            ),
            Self::Unreachable { instance } => format!(
                "{} is in {tool}.lock, and nothing depends on it",
                e(&instance.to_string())
            ),
            Self::Invariant(_) => {
                format!(
                    "{tool}.lock's graph breaks an invariant {tool} names no line for (a bug in {tool})"
                )
            }
            Self::Placement { text } => text.clone(),
        }
    }
}

/// A lock that parses but no longer describes one settled graph (a merge
/// or an edit changed it): drift, which a resolve with the lock as its
/// preference repairs. `Display` is the `--frozen` refusal's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphDrift<A: LockArm> {
    /// Every violation, requirers in key order (the root first).
    pub violations: Vec<LockViolation<Sc<A>, Nm<A>>>,
}

impl<A: LockArm> Display for GraphDrift<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.lock no longer describes one settled graph (a merge or an edit changed it):",
            A::TOOL
        )?;
        for violation in &self.violations {
            let line = violation.line(A::TOOL, A::ROOT_FILE);
            write!(f, "\n  {}", line.replace('\n', "\n  "))?;
        }
        write!(
            f,
            "\n— run {} install without --frozen to resolve it again",
            A::TOOL
        )
    }
}

impl<A: LockArm> std::error::Error for GraphDrift<A> {}

/// The derivation's policy's pattern type: its cooldown is off, so it
/// exempts nothing.
#[derive(Debug, Clone, Copy)]
pub struct NoPattern;

/// The derivation's own view of one requirer.
struct Requiring<'a, A: LockArm> {
    requirer: Requirer<Sc<A>, Nm<A>>,
    deps: Vec<Dependency<Sc<A>, Nm<A>>>,
    maps: &'a DependencyMaps,
    slots: &'a BTreeMap<String, Slot<Sc<A>>>,
    root: bool,
}

/// What one edge derives to.
enum Derived<S: VersionScheme, N> {
    Target(EdgeTarget<S, N>, Option<Slot<S>>),
    Violation(LockViolation<S, N>),
}

/// Derive the graph a lock describes: every edge's target or absence from
/// its declared spec, the lock's instances of the name, and the edge's
/// slot.
///
/// The arm classes each requirer's declared maps into edges
/// ([`LockArm::dependencies`]). For an edge to a name with instances I and
/// slot s:
///
/// - **A spec that is no range** (not a registry spec, a tag, invalid): an
///   optional dependency's is absent, dropped with the spec's reason, when
///   the ecosystem's installer drops it too (not a registry spec, or
///   invalid for both); an optional peer's is absent, never required, while
///   I is empty; anything else, and any at the root, breaks the graph. A
///   name the arm's grammar refuses has no edge, and breaks the graph on a
///   required class or at the root.
/// - **s present**: I holds two or more, and exactly one sits in s; that
///   one is the target, and must satisfy the range. A required peer here
///   breaks the graph (it needs the one instance), and an optional peer
///   needs exactly one of I to satisfy it.
/// - **I empty**: a required edge breaks the graph, an optional dependency
///   is dropped for no version, an optional peer is never required.
/// - **Nothing in I satisfies**: a required edge breaks the graph, an
///   optional dependency is dropped for no version, an optional peer is
///   unsatisfied, naming I.
/// - **One in I**: the target.
/// - **Two or more in I and no s**: breaks the graph.
///
/// Then: a slot for a name the requirer has no edge to, one instance named
/// by two slot texts, and an instance nothing reaches (an edge that broke
/// counts as reaching every instance of its name, so the instances behind
/// one broken edge aren't reported twice) each break it; and the graph is
/// held to `check_invariants` with the lock's root as its input and a
/// policy of the slot texts the lock uses. A graph that breaks none of
/// these is then held to [`placement_refusals`]: a hand edit can encode a
/// graph no `node_modules` tree holds, which the resolver would refuse, and
/// each refusal is a [`LockViolation::Placement`].
///
/// Every instance is [`Origin::Locked`]; the graph has no notes.
///
/// # Errors
///
/// [`GraphDrift`] with every violation.
pub fn derive_graph<A: LockArm>(lock: &Lock<A>) -> Result<LockResolution<A>, GraphDrift<A>> {
    let mut by_name: BTreeMap<&Nm<A>, Vec<&LockKey<A>>> = BTreeMap::new();
    for id in lock.packages.keys() {
        by_name.entry(&id.name).or_default().push(id);
    }
    let mut requirers = vec![Requiring::<A> {
        requirer: Requirer::Root,
        deps: A::root_dependencies(&lock.root.maps, &lock.root.extra),
        maps: &lock.root.maps,
        slots: &lock.root.slots,
        root: true,
    }];
    for (id, entry) in &lock.packages {
        requirers.push(Requiring {
            requirer: Requirer::Instance(id.clone()),
            deps: A::dependencies(&entry.maps, &entry.extra),
            maps: &entry.maps,
            slots: &entry.slots,
            root: false,
        });
    }

    let mut violations = Vec::new();
    let mut edge_maps: Vec<EdgeMap<Sc<A>, Nm<A>>> = Vec::with_capacity(requirers.len());
    // Edges that broke, by requirer and name: the invariant check's own
    // report of them is dropped, and they reach every instance of the name.
    let mut broken: Broken<A> = BTreeSet::new();
    let mut named_by: BTreeMap<LockKey<A>, BTreeSet<Slot<Sc<A>>>> = BTreeMap::new();
    let mut broken_names: BTreeSet<&Nm<A>> = BTreeSet::new();
    for requiring in &requirers {
        let mut edges: EdgeMap<Sc<A>, Nm<A>> = BTreeMap::new();
        let mut edge_names: BTreeSet<String> = BTreeSet::new();
        for dep in &requiring.deps {
            let (name, class, spec) = match dep {
                Dependency::BadName { raw, class, .. } => {
                    if requiring.root || required(*class) {
                        broken.insert((requiring.requirer.clone(), raw.clone()));
                        violations.push(LockViolation::NoInstance {
                            requirer: requiring.requirer.clone(),
                            name: raw.clone(),
                            spec: requiring.maps.spec_of(raw).unwrap_or_default().to_string(),
                        });
                    }
                    continue;
                }
                Dependency::Edge { name, class, spec } => (name, *class, spec),
            };
            if !requiring.root && class == DepClass::Dev {
                continue;
            }
            let text = name.to_string();
            edge_names.insert(text.clone());
            let instances = by_name.get(name).map_or(&[][..], Vec::as_slice);
            let declared = requiring.maps.spec_of(&text).unwrap_or_default();
            match derive_edge::<A>(
                &requiring.requirer,
                name,
                class,
                spec,
                declared,
                instances,
                requiring.slots.get(&text),
                requiring.root,
            ) {
                Derived::Target(target, slot) => {
                    if let (EdgeTarget::Instance(id), Some(slot)) = (&target, slot) {
                        named_by.entry(id.clone()).or_default().insert(slot);
                    }
                    edges.entry(class).or_default().insert(
                        name.clone(),
                        ResolvedEdge {
                            spec: spec.clone(),
                            target,
                        },
                    );
                }
                Derived::Violation(violation) => {
                    broken.insert((requiring.requirer.clone(), text));
                    broken_names.insert(name);
                    violations.push(violation);
                }
            }
        }
        for name in requiring.slots.keys() {
            if !edge_names.contains(name) {
                violations.push(LockViolation::SlotWithoutDependency {
                    requirer: requiring.requirer.clone(),
                    name: name.clone(),
                });
            }
        }
        edge_maps.push(edges);
    }
    for (instance, slots) in &named_by {
        let mut slots = slots.iter();
        if let (Some(first), Some(second)) = (slots.next(), slots.next()) {
            violations.push(LockViolation::TwoSlots {
                instance: instance.clone(),
                first: first.clone(),
                second: second.clone(),
            });
        }
    }

    let mut edge_maps = edge_maps.into_iter();
    let root = edge_maps.next().unwrap_or_default();
    let mut instances = BTreeMap::new();
    for ((id, entry), edges) in lock.packages.iter().zip(edge_maps) {
        instances.insert(
            id.clone(),
            Instance {
                origin: Origin::Locked,
                manifest: Arc::new(entry_manifest(entry)),
                edges,
            },
        );
    }
    let resolution = Resolution {
        root,
        instances,
        notes: Vec::new(),
    };

    // Reachability: a broken edge reaches every instance of its name.
    let mut reached: BTreeSet<&LockKey<A>> = BTreeSet::new();
    let mut queue: Vec<&EdgeMap<Sc<A>, Nm<A>>> = vec![&resolution.root];
    let mut broken_queue: Vec<&Nm<A>> = broken_names
        .iter()
        .copied()
        .filter(|name| {
            broken
                .iter()
                .any(|(r, n)| *r == Requirer::Root && *n == name.to_string())
        })
        .collect();
    loop {
        if let Some(edges) = queue.pop() {
            for edge in edges.values().flat_map(BTreeMap::values) {
                if let EdgeTarget::Instance(target) = &edge.target
                    && let Some((key, node)) = resolution.instances.get_key_value(target)
                    && reached.insert(key)
                {
                    queue.push(&node.edges);
                    push_broken::<A>(&broken, &broken_names, key, &mut broken_queue);
                }
            }
        } else if let Some(name) = broken_queue.pop() {
            for key in by_name.get(name).map_or(&[][..], Vec::as_slice) {
                if let Some((key, node)) = resolution.instances.get_key_value(*key)
                    && reached.insert(key)
                {
                    queue.push(&node.edges);
                    push_broken::<A>(&broken, &broken_names, key, &mut broken_queue);
                }
            }
        } else {
            break;
        }
    }
    for id in lock.packages.keys() {
        if !reached.contains(id) {
            violations.push(LockViolation::Unreachable {
                instance: id.clone(),
            });
        }
    }

    let input = ResolveInput {
        root: A::root_dependencies(&lock.root.maps, &lock.root.extra),
        policy: slot_policy::<A>(lock, &by_name),
        preference: BTreeMap::new(),
        routes: BTreeMap::new(),
        unlock: BTreeSet::new(),
        now: SystemTime::UNIX_EPOCH,
    };
    if let Err(found) = check_invariants(&input, &resolution) {
        for violation in found {
            let covered = match &violation {
                InvariantViolation::MissingEdge {
                    requirer, name, ..
                } => broken.contains(&(requirer.clone(), name.to_string())),
                // Reported above, with broken edges counted.
                InvariantViolation::Unreachable { .. }
                // Each implies a broken edge or an instance nothing
                // reaches: an instance of a name with two or more is only
                // a target through a slot.
                | InvariantViolation::SeveralInstances { .. }
                | InvariantViolation::OutsideSlots { .. }
                | InvariantViolation::SharedSlot { .. } => true,
                _ => false,
            };
            if !covered {
                violations.push(LockViolation::Invariant(violation));
            }
        }
    }

    if violations.is_empty() {
        violations.extend(placement_refusals(&resolution).iter().map(|refusal| {
            LockViolation::Placement {
                text: A::placement_text(refusal),
            }
        }));
    }
    if violations.is_empty() {
        Ok(resolution)
    } else {
        Err(GraphDrift { violations })
    }
}

/// Queue the names `key`'s broken edges lead to.
fn push_broken<'a, A: LockArm>(
    broken: &Broken<A>,
    names: &BTreeSet<&'a Nm<A>>,
    key: &LockKey<A>,
    queue: &mut Vec<&'a Nm<A>>,
) {
    for name in names {
        if broken.contains(&(Requirer::Instance(key.clone()), name.to_string())) {
            queue.push(name);
        }
    }
}

/// The policy a lock's slots imply: for each name with two or more
/// instances, the slot texts its edges use. A name whose texts make no
/// valid allowance (one text, or overlapping ones) is left out: its
/// broken edges, or the instance nothing reaches, are reported already.
fn slot_policy<A: LockArm>(
    lock: &Lock<A>,
    by_name: &BTreeMap<&Nm<A>, Vec<&LockKey<A>>>,
) -> Policy<Sc<A>, Nm<A>, NoPattern> {
    let mut used: BTreeMap<String, BTreeSet<Slot<Sc<A>>>> = BTreeMap::new();
    let all_slots =
        std::iter::once(&lock.root.slots).chain(lock.packages.values().map(|e| &e.slots));
    for slots in all_slots {
        for (name, slot) in slots {
            used.entry(name.clone()).or_default().insert(slot.clone());
        }
    }
    let mut allow: Vec<(Nm<A>, Vec<String>)> = by_name
        .iter()
        .filter(|(_, instances)| instances.len() >= 2)
        .filter_map(|(name, _)| {
            used.get(&name.to_string()).map(|slots| {
                (
                    (*name).clone(),
                    slots.iter().map(ToString::to_string).collect(),
                )
            })
        })
        .collect();
    loop {
        match Policy::new(allow.clone(), Cooldown::off()) {
            Ok(policy) => return policy,
            Err(problems) => {
                let bad: BTreeSet<Nm<A>> = problems.into_iter().map(|p| p.name).collect();
                allow.retain(|(name, _)| !bad.contains(name));
            }
        }
    }
}

/// Whether an edge of `class` must have an instance.
const fn required(class: DepClass) -> bool {
    matches!(class, DepClass::Prod | DepClass::Peer | DepClass::Dev)
}

/// One edge's target (the rules: [`derive_graph`]).
#[expect(
    clippy::too_many_arguments,
    reason = "one edge's whole context; a struct would only rename the arguments"
)]
fn derive_edge<A: LockArm>(
    requirer: &Requirer<Sc<A>, Nm<A>>,
    name: &Nm<A>,
    class: DepClass,
    spec: &Spec<Sc<A>>,
    declared: &str,
    instances: &[&LockKey<A>],
    slot: Option<&Slot<Sc<A>>>,
    root: bool,
) -> Derived<Sc<A>, Nm<A>> {
    use Derived::{Target, Violation};
    let versions = || -> Vec<Ver<A>> { instances.iter().map(|i| i.version.clone()).collect() };
    let absent = |absence| Target(EdgeTarget::Absent(absence), None);
    let Spec::Range(range) = spec else {
        return derive_non_range::<A>(requirer, name, class, spec, declared, instances, root);
    };
    let satisfying: Vec<&LockKey<A>> = instances
        .iter()
        .copied()
        .filter(|i| <Sc<A> as VersionScheme>::satisfies(range, &i.version))
        .collect();
    if let Some(slot) = slot {
        if instances.len() < 2 {
            return Violation(LockViolation::StraySlot {
                requirer: requirer.clone(),
                name: name.clone(),
                slot: slot.clone(),
                count: instances.len(),
            });
        }
        let in_slot: Vec<&LockKey<A>> = instances
            .iter()
            .copied()
            .filter(|i| slot.contains(&i.version))
            .collect();
        let target = match in_slot[..] {
            [] => {
                return Violation(LockViolation::SlotMatchesNone {
                    requirer: requirer.clone(),
                    name: name.clone(),
                    slot: slot.clone(),
                    versions: versions(),
                });
            }
            [one] => one,
            _ => {
                return Violation(LockViolation::SlotMatchesSeveral {
                    requirer: requirer.clone(),
                    name: name.clone(),
                    slot: slot.clone(),
                    versions: in_slot.iter().map(|i| i.version.clone()).collect(),
                });
            }
        };
        if class == DepClass::Peer {
            return Violation(LockViolation::PeerNeedsOne {
                requirer: requirer.clone(),
                name: name.clone(),
                spec: declared.to_string(),
                versions: versions(),
            });
        }
        if class == DepClass::OptionalPeer && satisfying.len() > 1 {
            return Violation(LockViolation::OptionalPeerAmbiguous {
                requirer: requirer.clone(),
                name: name.clone(),
                spec: declared.to_string(),
                matching: satisfying.iter().map(|i| i.version.clone()).collect(),
                slotted: true,
            });
        }
        if !satisfying.contains(&target) {
            return Violation(LockViolation::NotSatisfied {
                requirer: requirer.clone(),
                spec: declared.to_string(),
                target: target.clone(),
            });
        }
        return Target(EdgeTarget::Instance(target.clone()), Some(slot.clone()));
    }
    let dropped = || {
        absent(Absence::Dropped(DropReason::NoVersion {
            range: range.clone(),
        }))
    };
    if instances.is_empty() {
        return match class {
            DepClass::Optional => dropped(),
            DepClass::OptionalPeer => absent(Absence::NotRequired),
            _ => Violation(LockViolation::NoInstance {
                requirer: requirer.clone(),
                name: name.to_string(),
                spec: declared.to_string(),
            }),
        };
    }
    if class == DepClass::Peer && instances.len() > 1 {
        return Violation(LockViolation::PeerNeedsOne {
            requirer: requirer.clone(),
            name: name.clone(),
            spec: declared.to_string(),
            versions: versions(),
        });
    }
    if satisfying.is_empty() {
        return match class {
            DepClass::Optional => dropped(),
            DepClass::OptionalPeer => absent(Absence::Unsatisfied {
                selected: instances.iter().map(|i| (*i).clone()).collect(),
            }),
            _ => Violation(match instances {
                [only] => LockViolation::NotSatisfied {
                    requirer: requirer.clone(),
                    spec: declared.to_string(),
                    target: (*only).clone(),
                },
                _ => LockViolation::MissingSlot {
                    requirer: requirer.clone(),
                    name: name.clone(),
                    spec: declared.to_string(),
                    versions: versions(),
                },
            }),
        };
    }
    if let [only] = instances {
        return Target(EdgeTarget::Instance((*only).clone()), None);
    }
    Violation(if class == DepClass::OptionalPeer {
        LockViolation::OptionalPeerAmbiguous {
            requirer: requirer.clone(),
            name: name.clone(),
            spec: declared.to_string(),
            matching: satisfying.iter().map(|i| i.version.clone()).collect(),
            slotted: false,
        }
    } else {
        LockViolation::MissingSlot {
            requirer: requirer.clone(),
            name: name.clone(),
            spec: declared.to_string(),
            versions: versions(),
        }
    })
}

/// An edge whose spec is no range (the rules: [`derive_graph`]).
fn derive_non_range<A: LockArm>(
    requirer: &Requirer<Sc<A>, Nm<A>>,
    name: &Nm<A>,
    class: DepClass,
    spec: &Spec<Sc<A>>,
    declared: &str,
    instances: &[&LockKey<A>],
    root: bool,
) -> Derived<Sc<A>, Nm<A>> {
    let absent = |absence| Derived::Target(EdgeTarget::Absent(absence), None);
    if !root {
        match (class, spec) {
            (DepClass::Optional, Spec::NotRegistry { spec }) => {
                return absent(Absence::Dropped(DropReason::NotRegistry {
                    spec: spec.clone(),
                }));
            }
            (
                DepClass::Optional,
                Spec::Invalid {
                    spec,
                    reason,
                    strictness: Strictness::Shared,
                },
            ) => {
                return absent(Absence::Dropped(DropReason::InvalidRange {
                    spec: spec.clone(),
                    reason: reason.clone(),
                }));
            }
            (DepClass::OptionalPeer, _) if instances.is_empty() => {
                return absent(Absence::NotRequired);
            }
            _ => {}
        }
    }
    Derived::Violation(instances.last().map_or_else(
        || LockViolation::NoInstance {
            requirer: requirer.clone(),
            name: name.to_string(),
            spec: declared.to_string(),
        },
        |target| LockViolation::NotSatisfied {
            requirer: requirer.clone(),
            spec: declared.to_string(),
            target: (*target).clone(),
        },
    ))
}

/// How two graphs differ in their instances and edges (origins, manifests
/// and notes aside), one line per difference: empty when every requirer
/// has the same edges to the same targets or absences.
#[must_use]
pub fn graph_differences<S, N, X, Y>(
    a: &Resolution<S, N, X>,
    b: &Resolution<S, N, Y>,
) -> Vec<String>
where
    S: VersionScheme,
    N: Ord + Display,
{
    let mut differences = Vec::new();
    for id in a.instances.keys() {
        if !b.instances.contains_key(id) {
            differences.push(format!("{id} only in the first"));
        }
    }
    for id in b.instances.keys() {
        if !a.instances.contains_key(id) {
            differences.push(format!("{id} only in the second"));
        }
    }
    let (ea, eb) = (edge_texts(a), edge_texts(b));
    for (edge, ta) in &ea {
        match eb.get(edge) {
            Some(tb) if tb == ta => {}
            Some(tb) => differences.push(format!("{edge}: {ta} vs {tb}")),
            None => differences.push(format!("{edge}: {ta} vs no edge")),
        }
    }
    for (edge, tb) in &eb {
        if !ea.contains_key(edge) {
            differences.push(format!("{edge}: no edge vs {tb}"));
        }
    }
    differences
}

/// Every edge of a graph as `requirer class name` → its target's text.
fn edge_texts<S: VersionScheme, N: Display, X>(
    resolution: &Resolution<S, N, X>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let requirers = std::iter::once(("root".to_string(), &resolution.root)).chain(
        resolution
            .instances
            .iter()
            .map(|(id, instance)| (id.to_string(), &instance.edges)),
    );
    for (who, edges) in requirers {
        for (class, by_name) in edges {
            for (name, edge) in by_name {
                out.insert(format!("{who} {class:?} {name}"), target_text(&edge.target));
            }
        }
    }
    out
}

fn target_text<S: VersionScheme, N: Display>(target: &EdgeTarget<S, N>) -> String {
    match target {
        EdgeTarget::Instance(id) => id.to_string(),
        EdgeTarget::Absent(Absence::NotRequired) => "absent: not required".into(),
        EdgeTarget::Absent(Absence::Unsatisfied { selected }) => format!(
            "absent: unsatisfied by {}",
            selected
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        EdgeTarget::Absent(Absence::Dropped(reason)) => format!(
            "absent: dropped ({})",
            match reason {
                DropReason::NotRegistry { .. } => "not a registry spec",
                DropReason::InvalidRange { .. } => "invalid range",
                DropReason::NoVersion { .. } => "no version",
            }
        ),
    }
}
