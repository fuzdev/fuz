//! Placement over the toy registry: the decided rules' fixtures (resolved,
//! placed, checked, listed), the check against trees broken one rule at a
//! time, and the host filter over hand-built graphs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::*;
use crate::entry::InstallPath;
use crate::platform::{Os, PlatformToken};
use crate::resolve::{
    Absence, Cooldown, DepClass, Dependency, DropReason, EdgeMap, EdgeTarget, Instance, InstanceId,
    Manifest, Origin, PlatformAxes, Policy, Resolution, ResolveError, ResolveInput, ResolveRefusal,
    ResolvedEdge, Spec, check_invariants, resolve, resolve_unplaced,
};
use crate::test_support::{
    FixtureRegistry, Search, SearchRoot, ToyPattern, ToyRelease, ToyScheme, Unplaceable,
    host_linux_x64_glibc, integrity_of, place_checked, rule_root_slots, search_tree, toy_dep, tr,
    tv,
};
use crate::{Exposure, Omit, PlacementViolation as V, Requirer};

type Graph = Resolution<ToyScheme, String, ()>;
type Tree = PlacedTree<ToyScheme, String>;

fn rel() -> ToyRelease {
    ToyRelease::new()
}

fn prod(name: &str, range: &str) -> Dependency<ToyScheme, String> {
    toy_dep(DepClass::Prod, name, range)
}

/// Resolve `root` over `registry` with `allow` as the policy's slots (no
/// cooldown), holding the graph to its invariants.
async fn resolved(
    registry: &FixtureRegistry,
    root: Vec<Dependency<ToyScheme, String>>,
    allow: &[(&str, &[&str])],
) -> Graph {
    let input = input(root, allow);
    let graph = resolve(registry, &input, 4).await.unwrap();
    check_invariants(&input, &graph).unwrap();
    graph
}

/// What `resolve` refuses for its placement alone: the refusals, and the
/// graph it refused (settled again without them), held to its invariants.
async fn refused(
    registry: &FixtureRegistry,
    root: Vec<Dependency<ToyScheme, String>>,
    allow: &[(&str, &[&str])],
) -> (Graph, Vec<ResolveRefusal<ToyScheme, String>>) {
    let input = input(root, allow);
    let Err(ResolveError::Refused(refused)) = resolve(registry, &input, 4).await else {
        panic!("expected a refusal");
    };
    let graph = resolve_unplaced(registry, &input, 4).await.unwrap();
    check_invariants(&input, &graph).unwrap();
    (graph, refused.refusals)
}

fn input(
    root: Vec<Dependency<ToyScheme, String>>,
    allow: &[(&str, &[&str])],
) -> ResolveInput<ToyScheme, String, (), ToyPattern> {
    let policy: Policy<ToyScheme, String, ToyPattern> = Policy::new(
        allow
            .iter()
            .map(|(name, slots)| {
                (
                    (*name).to_string(),
                    slots.iter().map(ToString::to_string).collect(),
                )
            })
            .collect(),
        Cooldown {
            days: 0,
            exempt: Vec::new(),
        },
    )
    .unwrap();
    ResolveInput {
        root,
        policy,
        preference: BTreeMap::new(),
        routes: BTreeMap::new(),
        unlock: BTreeSet::new(),
        now: SystemTime::UNIX_EPOCH + Duration::from_hours(100 * 24),
    }
}

/// A path with each `node_modules/` written `/`.
fn short(path: &str) -> String {
    format!(
        "/{}",
        path.trim_start_matches("node_modules/")
            .replace("/node_modules/", "/")
    )
}

/// The tree as `path=name@version` lines, paths [`short`].
fn listing(tree: &Tree) -> Vec<String> {
    tree.copies
        .iter()
        .map(|c| format!("{}={}", short(c.path.as_str()), c.instance))
        .collect()
}

fn placed(graph: &Graph) -> Tree {
    let (tree, excused) = place_checked(graph);
    assert_eq!(excused, None);
    tree
}

/// The placer's tree, whatever the check says of it.
fn placed_unchecked(graph: &Graph) -> Tree {
    place(graph)
}

fn id(text: &str) -> InstanceId<ToyScheme, String> {
    let (name, version) = text.rsplit_once('@').unwrap();
    InstanceId {
        name: name.to_string(),
        version: tv(version),
    }
}

/// `tree` with the copy at `path` (written short, `/a/b`) set to `instance`,
/// added when absent; `None` removes it.
fn with(tree: &Tree, path: &str, instance: Option<&str>) -> Tree {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let full = format!("node_modules/{}", segments.join("/node_modules/"));
    let mut copies: Vec<PlacedCopy<ToyScheme, String>> = tree
        .copies
        .iter()
        .filter(|c| c.path.as_str() != full)
        .cloned()
        .collect();
    if let Some(instance) = instance {
        copies.push(PlacedCopy {
            path: InstallPath::new(full),
            instance: id(instance),
        });
    }
    copies.sort_by(|a, b| a.path.cmp(&b.path));
    PlacedTree { copies }
}

fn violations(graph: &Graph, tree: &Tree) -> Vec<V<ToyScheme, String>> {
    check_placement(graph, tree).err().unwrap_or_default()
}

// --- The decided rules, resolved and placed --------------------------------

/// vite's optional peer `yaml ^2` is unsatisfied by the one yaml selected
/// (`yaml@1`, postcss-load-config's): yaml nests under postcss-load-config
/// and the root slot stays empty, npm's own stable shape.
#[tokio::test]
async fn an_unsatisfied_optional_peer_hides_the_name_by_nesting() {
    let registry = FixtureRegistry::new()
        .publish("yaml", "1.10.0", rel())
        .publish("yaml", "2.9.1", rel())
        .publish(
            "vite",
            "8.0.0",
            rel().dep(DepClass::OptionalPeer, "yaml", "^2.4.2"),
        )
        .publish(
            "postcss-load-config",
            "3.1.4",
            rel().dep(DepClass::Prod, "yaml", "^1.10.2 || ^1.10.0"),
        );
    let graph = resolved(
        &registry,
        vec![
            prod("vite", "^8.0.0"),
            prod("postcss-load-config", "^3.0.0"),
        ],
        &[],
    )
    .await;
    let tree = placed(&graph);
    assert_eq!(
        listing(&tree),
        [
            "/postcss-load-config=postcss-load-config@3.1.4",
            "/postcss-load-config/yaml=yaml@1.10.0",
            "/vite=vite@8.0.0",
        ]
    );
    // The placer mutated: the hidden copy flat at the root.
    let flat = with(
        &with(&tree, "/postcss-load-config/yaml", None),
        "/yaml",
        Some("yaml@1.10.0"),
    );
    let found = violations(&graph, &flat);
    assert!(
        matches!(&found[..], [V::ReachesHidden { dependent, .. }] if dependent.as_str() == "node_modules/vite"),
        "{found:?}"
    );
}

fn minimatch_registry() -> FixtureRegistry {
    FixtureRegistry::new()
        .publish(
            "minimatch",
            "3.1.2",
            rel().dep(DepClass::Prod, "brace-expansion", "^1.1.7"),
        )
        .publish(
            "minimatch",
            "10.0.3",
            rel().dep(DepClass::Prod, "brace-expansion", "^2.0.1"),
        )
        .publish("brace-expansion", "1.1.12", rel())
        .publish("brace-expansion", "2.0.2", rel())
        .publish(
            "glob",
            "7.2.3",
            rel().dep(DepClass::Prod, "minimatch", "^3.1.1"),
        )
        .publish(
            "eslint",
            "9.0.0",
            rel().dep(DepClass::Prod, "minimatch", "^3.1.2"),
        )
        .publish(
            "ts-eslint",
            "8.0.0",
            rel().dep(DepClass::Prod, "minimatch", "^10.0.0"),
        )
        .publish(
            "braces",
            "3.0.0",
            rel().dep(DepClass::Prod, "brace-expansion", "^1.0.0"),
        )
}

const MINIMATCH_SLOTS: &[(&str, &[&str])] = &[
    ("minimatch", &["3", "10"]),
    ("brace-expansion", &["1", "2"]),
];

/// Two lines with requirers on both: the line with more dependents takes
/// the root slot, the other nests under its requirer, and the nested
/// line's own dependency, conflicting at the root, cascades to the
/// shallowest ancestor where it conflicts with nothing (its requirer's
/// requirer, not the nested copy itself).
#[tokio::test]
async fn a_second_line_nests_and_its_dependencies_cascade() {
    let graph = resolved(
        &minimatch_registry(),
        vec![
            prod("glob", "^7.0.0"),
            prod("eslint", "^9.0.0"),
            prod("ts-eslint", "^8.0.0"),
            prod("braces", "^3.0.0"),
        ],
        MINIMATCH_SLOTS,
    )
    .await;
    assert_eq!(
        listing(&placed(&graph)),
        [
            "/brace-expansion=brace-expansion@1.1.12",
            "/braces=braces@3.0.0",
            "/eslint=eslint@9.0.0",
            "/glob=glob@7.2.3",
            "/minimatch=minimatch@3.1.2",
            "/ts-eslint=ts-eslint@8.0.0",
            "/ts-eslint/brace-expansion=brace-expansion@2.0.2",
            "/ts-eslint/minimatch=minimatch@10.0.3",
        ]
    );
}

/// The root's own edge takes its line's root slot, though the other line
/// has more dependents; the other nests under each of its requirers, and
/// the root's line's dependency cascades under it.
#[tokio::test]
async fn the_roots_edge_takes_the_root_slot_first() {
    let graph = resolved(
        &minimatch_registry(),
        vec![
            prod("glob", "^7.0.0"),
            prod("eslint", "^9.0.0"),
            prod("braces", "^3.0.0"),
            prod("minimatch", "^10.0.0"),
        ],
        MINIMATCH_SLOTS,
    )
    .await;
    assert_eq!(
        listing(&placed(&graph)),
        [
            "/brace-expansion=brace-expansion@1.1.12",
            "/braces=braces@3.0.0",
            "/eslint=eslint@9.0.0",
            "/eslint/minimatch=minimatch@3.1.2",
            "/glob=glob@7.2.3",
            "/glob/minimatch=minimatch@3.1.2",
            "/minimatch=minimatch@10.0.3",
            "/minimatch/brace-expansion=brace-expansion@2.0.2",
        ]
    );
}

fn fdir_registry(svelte_check_needs_picomatch: bool) -> FixtureRegistry {
    let svelte_check = if svelte_check_needs_picomatch {
        rel()
            .dep(DepClass::Prod, "fdir", "^6.2.0")
            .dep(DepClass::Prod, "picomatch", "^4.0.0")
    } else {
        rel().dep(DepClass::Prod, "fdir", "^6.2.0")
    };
    FixtureRegistry::new()
        .publish("picomatch", "2.3.1", rel())
        .publish("picomatch", "4.0.3", rel())
        .publish(
            "anymatch",
            "3.1.3",
            rel().dep(DepClass::Prod, "picomatch", "^2.0.4"),
        )
        .publish(
            "micromatch",
            "4.0.8",
            rel().dep(DepClass::Prod, "picomatch", "^2.3.1"),
        )
        .publish(
            "readdirp",
            "3.6.0",
            rel().dep(DepClass::Prod, "picomatch", "^2.2.1"),
        )
        .publish(
            "chokidar",
            "3.6.0",
            rel().dep(DepClass::Prod, "picomatch", "^2.0.0"),
        )
        .publish(
            "fdir",
            "6.5.0",
            rel().dep(DepClass::OptionalPeer, "picomatch", "^3.0.0 || ^4.0.0"),
        )
        .publish(
            "tinyglobby",
            "0.2.15",
            rel()
                .dep(DepClass::Prod, "fdir", "^6.5.0")
                .dep(DepClass::Prod, "picomatch", "^4.0.3"),
        )
        .publish("svelte-check", "4.3.0", svelte_check)
}

fn fdir_root() -> Vec<Dependency<ToyScheme, String>> {
    vec![
        prod("anymatch", "^3.0.0"),
        prod("chokidar", "^3.0.0"),
        prod("micromatch", "^4.0.0"),
        prod("readdirp", "^3.0.0"),
        prod("tinyglobby", "^0.2.0"),
        prod("svelte-check", "^4.0.0"),
    ]
}

/// fdir's optional peer binds to picomatch@4, the line without the root
/// slot: fdir gives up its own root slot and sits beside a picomatch@4 under
/// each requirer, never with the peer under itself. Each requirer needs
/// picomatch@4 itself, so each copy is kept by more than the optional peer.
#[tokio::test]
async fn an_optional_peer_bound_to_a_nested_slot_places_its_requirer_beside_it() {
    let graph = resolved(
        &fdir_registry(true),
        fdir_root(),
        &[("picomatch", &["2", "4"])],
    )
    .await;
    let tree = placed(&graph);
    assert_eq!(
        listing(&tree),
        [
            "/anymatch=anymatch@3.1.3",
            "/chokidar=chokidar@3.6.0",
            "/micromatch=micromatch@4.0.8",
            "/picomatch=picomatch@2.3.1",
            "/readdirp=readdirp@3.6.0",
            "/svelte-check=svelte-check@4.3.0",
            "/svelte-check/fdir=fdir@6.5.0",
            "/svelte-check/picomatch=picomatch@4.0.3",
            "/tinyglobby=tinyglobby@0.2.15",
            "/tinyglobby/fdir=fdir@6.5.0",
            "/tinyglobby/picomatch=picomatch@4.0.3",
        ]
    );
    assert!(copy_flags(&graph, &tree).values().all(|f| !f.extraneous));

    // The placer mutated: fdir flat with its peer under it, which npm also
    // reads as extraneous (only the optional peer reaches it).
    let local = with(
        &with(
            &with(&tree, "/svelte-check/fdir", None),
            "/tinyglobby/fdir",
            None,
        ),
        "/fdir",
        Some("fdir@6.5.0"),
    );
    let local = with(&local, "/fdir/picomatch", Some("picomatch@4.0.3"));
    let found = violations(&graph, &local);
    assert!(
        matches!(
            &found[..],
            [V::PeerLocal { dependent, .. }, V::OptionalPeerOnly { path, .. }]
                if dependent.as_str() == "node_modules/fdir"
                    && path.as_str() == "node_modules/fdir/node_modules/picomatch"
        ),
        "{found:?}"
    );
}

/// When svelte-check doesn't need picomatch@4 itself, the copy beside its
/// fdir is reached only by fdir's optional peer: npm calls it extraneous
/// and `npm ci` leaves it out, and no layout shares it (picomatch@2 holds
/// the top), so the graph is refused, naming the bound peer.
#[tokio::test]
async fn a_copy_only_an_optional_peer_reaches_is_refused() {
    let (graph, refusals) = refused(
        &fdir_registry(false),
        fdir_root(),
        &[("picomatch", &["2", "4"])],
    )
    .await;
    let [
        ResolveRefusal::NoLayout {
            peers,
            bound,
            violations,
        },
    ] = &refusals[..]
    else {
        panic!("{refusals:?}");
    };
    assert!(peers.is_empty());
    let bound: Vec<(String, Requirer<ToyScheme, String>, String)> = bound
        .iter()
        .map(|b| {
            (
                b.name.clone(),
                b.peer.requirer.clone(),
                b.instance.to_string(),
            )
        })
        .collect();
    assert_eq!(
        bound,
        [(
            "picomatch".to_string(),
            Requirer::Instance(id("fdir@6.5.0")),
            "picomatch@4.0.3".to_string()
        )]
    );
    assert!(matches!(
        &violations[..],
        [V::OptionalPeerOnly { path, .. }]
            if path.as_str() == "node_modules/svelte-check/node_modules/picomatch"
    ));
    let tree = placed_unchecked(&graph);
    let flags = copy_flags(&graph, &tree);
    assert!(
        flags[&InstallPath::new("node_modules/svelte-check/node_modules/picomatch")].extraneous
    );
    assert!(!flags[&InstallPath::new("node_modules/tinyglobby/node_modules/picomatch")].extraneous);
}

/// An optional dependency `s` dropped still resolves to the copy beside
/// it, and npm's flags count that edge: the picomatch@4-like copy under `s`,
/// bound by `f`'s optional peer, is kept, not extraneous.
#[test]
fn a_dropped_optional_dependency_keeps_the_copy_it_resolves_to() {
    let graph = hand_graph(
        &[
            (DepClass::Prod, "a@1.0.0"),
            (DepClass::Prod, "b@1.0.0"),
            (DepClass::Prod, "c@1.0.0"),
            (DepClass::Prod, "s@1.0.0"),
            (DepClass::Prod, "t@1.0.0"),
        ],
        &[
            ("a@1.0.0", &[(DepClass::Prod, "p@2.0.0")]),
            ("b@1.0.0", &[(DepClass::Prod, "p@2.0.0")]),
            ("c@1.0.0", &[(DepClass::Prod, "p@2.0.0")]),
            (
                "s@1.0.0",
                &[(DepClass::Prod, "f@1.0.0"), (DepClass::Optional, "-p")],
            ),
            (
                "t@1.0.0",
                &[(DepClass::Prod, "f@1.0.0"), (DepClass::Prod, "p@4.0.0")],
            ),
            ("f@1.0.0", &[(DepClass::OptionalPeer, "p@4.0.0")]),
            ("p@2.0.0", &[]),
            ("p@4.0.0", &[]),
        ],
        &[],
    );
    let (tree, excused) = place_checked(&graph);
    assert_eq!(excused, None);
    assert!(
        listing(&tree).contains(&"/s/p=p@4.0.0".to_string()),
        "{:?}",
        listing(&tree)
    );
    assert!(copy_flags(&graph, &tree).values().all(|f| !f.extraneous));
    assert!(placement_refusals(&graph).is_empty());
}

/// One instance two requirers share sits flat once; two lines with one
/// dependent each tie, and the higher takes the root slot.
#[tokio::test]
async fn a_diamond_shares_one_copy_and_a_tie_goes_to_the_higher_line() {
    let registry = FixtureRegistry::new()
        .publish(
            "a",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "c", "^1.0.0")
                .dep(DepClass::Prod, "d", "^1.0.0"),
        )
        .publish(
            "b",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "c", "^2.0.0")
                .dep(DepClass::Prod, "d", "^1.0.0"),
        )
        .publish("c", "1.0.0", rel())
        .publish("c", "2.0.0", rel())
        .publish("d", "1.0.0", rel());
    let graph = resolved(
        &registry,
        vec![prod("a", "^1.0.0"), prod("b", "^1.0.0")],
        &[("c", &["1", "2"])],
    )
    .await;
    assert_eq!(
        listing(&placed(&graph)),
        [
            "/a=a@1.0.0",
            "/a/c=c@1.0.0",
            "/b=b@1.0.0",
            "/c=c@2.0.0",
            "/d=d@1.0.0",
        ]
    );
}

/// A placement that would shadow a placed copy's own target sends that
/// target under the copy instead, and the copy it used to reach, now
/// reached by nothing, is pruned: `e@1` nests under `a`, so `a`'s child
/// `d@2` takes its `e@2` under itself, and the root's `e@2` goes.
#[tokio::test]
async fn a_shadowed_target_moves_under_its_dependent_and_the_unreached_copy_goes() {
    let registry = FixtureRegistry::new()
        .publish(
            "a",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "d", "^2.0.0")
                .dep(DepClass::Prod, "e", "^1.0.0"),
        )
        .publish("d", "1.0.0", rel())
        .publish("d", "2.0.0", rel().dep(DepClass::Prod, "e", "^2.0.0"))
        .publish("e", "1.0.0", rel())
        .publish("e", "2.0.0", rel());
    let graph = resolved(
        &registry,
        vec![prod("a", "^1.0.0"), prod("d", "^1.0.0")],
        &[("d", &["1", "2"]), ("e", &["1", "2"])],
    )
    .await;
    assert_eq!(
        listing(&placed(&graph)),
        [
            "/a=a@1.0.0",
            "/a/d=d@2.0.0",
            "/a/d/e=e@2.0.0",
            "/a/e=e@1.0.0",
            "/d=d@1.0.0",
        ]
    );
}

/// A name some optional peer must not reach stays out of the root slot
/// though its forbidder is placed later (`c@2`, a second line nested under
/// `e`): `b` nests under `a`, so `c@2` has a place.
#[tokio::test]
async fn a_hidden_name_stays_off_the_root_before_its_forbidder_is_placed() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "b", "^1.0.0"))
        .publish("b", "1.0.0", rel())
        .publish("c", "1.0.0", rel())
        .publish(
            "c",
            "2.0.0",
            rel().dep(DepClass::OptionalPeer, "b", "^2.0.0"),
        )
        .publish("e", "1.0.0", rel().dep(DepClass::Prod, "c", "^2.0.0"));
    let graph = resolved(
        &registry,
        vec![
            prod("a", "^1.0.0"),
            prod("c", "^1.0.0"),
            prod("e", "^1.0.0"),
        ],
        &[("c", &["1", "2"])],
    )
    .await;
    assert_eq!(
        listing(&placed(&graph)),
        [
            "/a=a@1.0.0",
            "/a/b=b@1.0.0",
            "/c=c@1.0.0",
            "/e=e@1.0.0",
            "/e/c=c@2.0.0",
        ]
    );
}

/// A peer's own peers are placed with it: `a`'s peer `c` has the peer `b`,
/// which `e`'s optional peer must not reach, so none of the three can sit
/// at the root, and all three sit under `d`.
#[tokio::test]
async fn a_chain_of_peers_is_placed_together() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel().dep(DepClass::Peer, "c", "^1.0.0"))
        .publish("c", "1.0.0", rel().dep(DepClass::Peer, "b", "^1.0.0"))
        .publish("b", "1.0.0", rel())
        .publish("d", "1.0.0", rel().dep(DepClass::Prod, "a", "^1.0.0"))
        .publish(
            "e",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "d", "^1.0.0")
                .dep(DepClass::OptionalPeer, "b", "^2.0.0"),
        );
    let graph = resolved(
        &registry,
        vec![prod("d", "^1.0.0"), prod("e", "^1.0.0")],
        &[],
    )
    .await;
    assert_eq!(
        listing(&placed(&graph)),
        [
            "/d=d@1.0.0",
            "/d/a=a@1.0.0",
            "/d/b=b@1.0.0",
            "/d/c=c@1.0.0",
            "/e=e@1.0.0"
        ]
    );
}

/// The root requires the name an optional peer must not reach: no tree
/// holds that graph (every package sees the root's `node_modules`), so the
/// resolver refuses it, naming the requirer, the copy, and package.json as
/// its holder; placed anyway, the check says so rather than the placer
/// hiding it.
#[tokio::test]
async fn a_hidden_name_the_root_requires_is_refused() {
    let registry = FixtureRegistry::new()
        .publish("yaml", "1.10.0", rel())
        .publish(
            "vite",
            "8.0.0",
            rel().dep(DepClass::OptionalPeer, "yaml", "^2.4.2"),
        );
    let (graph, refusals) = refused(
        &registry,
        vec![prod("vite", "^8.0.0"), prod("yaml", "^1.0.0")],
        &[],
    )
    .await;
    let [
        ResolveRefusal::OptionalPeerExposed {
            name,
            peer,
            exposed,
            holder,
            at: Exposure::Top { through: None },
        },
    ] = &refusals[..]
    else {
        panic!("{refusals:?}");
    };
    assert_eq!(name, "yaml");
    assert_eq!(peer.requirer, Requirer::Instance(id("vite@8.0.0")));
    assert_eq!(*exposed, id("yaml@1.10.0"));
    assert_eq!(holder.requirer, Requirer::Root);
    let (tree, excused) = place_checked(&graph);
    assert_eq!(excused, Some(Unplaceable::HiddenAtRoot));
    let found = violations(&graph, &tree);
    assert!(matches!(&found[..], [V::ReachesHidden { .. }]), "{found:?}");
}

/// The same through a peer: package.json depends on `r`, whose peer `y`
/// sits beside it at the top, where `v` (whose optional peer `y` the
/// selection misses) sees it. The holder is `r`'s peer.
#[test]
fn a_hidden_name_a_root_dependencys_peer_holds_is_refused() {
    let graph = hand_graph(
        &[(DepClass::Prod, "r@1.0.0"), (DepClass::Prod, "v@1.0.0")],
        &[
            ("r@1.0.0", &[(DepClass::Peer, "y@1.0.0")]),
            ("v@1.0.0", &[(DepClass::OptionalPeer, "~y")]),
            ("y@1.0.0", &[]),
        ],
        &[],
    );
    let refusals = placement_refusals(&graph);
    let [
        ResolveRefusal::OptionalPeerExposed {
            holder,
            at: Exposure::Top { through: None },
            ..
        },
    ] = &refusals[..]
    else {
        panic!("{refusals:?}");
    };
    assert_eq!(holder.requirer, Requirer::Instance(id("r@1.0.0")));
    assert_eq!(holder.class, DepClass::Peer);
}

/// A requirer's own dependency with the hidden name as its peer: the peer
/// sits beside the dependency, which the requirer sees.
#[test]
fn a_hidden_name_a_dependencys_peer_holds_is_refused_beside_it() {
    let graph = hand_graph(
        &[(DepClass::Prod, "g@1.0.0")],
        &[
            ("g@1.0.0", &[(DepClass::Prod, "f@1.0.0")]),
            (
                "f@1.0.0",
                &[(DepClass::Prod, "d@1.0.0"), (DepClass::OptionalPeer, "~b")],
            ),
            ("d@1.0.0", &[(DepClass::Peer, "b@1.0.0")]),
            ("b@1.0.0", &[]),
        ],
        &[],
    );
    let refusals = placement_refusals(&graph);
    let [
        ResolveRefusal::OptionalPeerExposed {
            exposed,
            holder,
            at: Exposure::Beside { via, via_class },
            ..
        },
    ] = &refusals[..]
    else {
        panic!("{refusals:?}");
    };
    assert_eq!(*exposed, id("b@1.0.0"));
    assert_eq!(*via, id("d@1.0.0"));
    assert_eq!(*via_class, DepClass::Prod);
    assert_eq!(holder.requirer, Requirer::Instance(id("d@1.0.0")));
}

/// Two instances of one name in the root's view: package.json's `c@1`, and
/// `p`'s peer `c@2`, which must sit beside `p` at the top too.
#[test]
fn two_instances_the_top_must_hold_are_refused() {
    let graph = hand_graph(
        &[
            (DepClass::Prod, "c@1.0.0"),
            (DepClass::Prod, "p@1.0.0"),
            (DepClass::Prod, "q@1.0.0"),
        ],
        &[
            ("c@1.0.0", &[]),
            ("c@2.0.0", &[]),
            ("p@1.0.0", &[(DepClass::OptionalPeer, "c@2.0.0")]),
            ("q@1.0.0", &[(DepClass::Prod, "c@2.0.0")]),
        ],
        &[],
    );
    let refusals = placement_refusals(&graph);
    let [ResolveRefusal::TopSlotConflict { name, holders }] = &refusals[..] else {
        panic!("{refusals:?}");
    };
    assert_eq!(name, "c");
    let who = |r: &Requirer<ToyScheme, String>| match r {
        Requirer::Root => "root".to_string(),
        Requirer::Instance(id) => id.to_string(),
    };
    let by: Vec<String> = holders
        .iter()
        .map(|h| {
            let bringers: Vec<String> = h.bringers.iter().map(who).collect();
            format!(
                "{} held by {} brought by {}",
                h.instance,
                who(&h.holder.requirer),
                bringers.join(",")
            )
        })
        .collect();
    assert_eq!(
        by,
        [
            "c@1.0.0 held by root brought by root",
            "c@2.0.0 held by p@1.0.0 brought by q@1.0.0",
        ]
    );
}

/// Two peers deep: `a`'s peer `b` sits at the top beside `a`, and `b`'s
/// peer `y` beside `b`, where `v` sees it. The holder is `b`'s peer, at the
/// top for `a`'s.
#[test]
fn a_hidden_name_at_the_top_through_two_peers_names_the_root_dependency() {
    let graph = hand_graph(
        &[(DepClass::Prod, "a@1.0.0"), (DepClass::Prod, "v@1.0.0")],
        &[
            ("a@1.0.0", &[(DepClass::Peer, "b@1.0.0")]),
            ("b@1.0.0", &[(DepClass::Peer, "y@1.0.0")]),
            ("v@1.0.0", &[(DepClass::OptionalPeer, "~y")]),
            ("y@1.0.0", &[]),
        ],
        &[],
    );
    let refusals = placement_refusals(&graph);
    let [
        ResolveRefusal::OptionalPeerExposed {
            holder,
            at: Exposure::Top { through },
            ..
        },
    ] = &refusals[..]
    else {
        panic!("{refusals:?}");
    };
    assert_eq!(holder.requirer, Requirer::Instance(id("b@1.0.0")));
    assert_eq!(*through, Some(id("a@1.0.0")));
}

/// The requirer sees the holder through its own peer: `f`'s peer `d` sits
/// beside `f`, and `d`'s peer `b` beside `d`.
#[test]
fn a_hidden_name_beside_the_requirers_peer_says_peer() {
    let graph = hand_graph(
        &[(DepClass::Prod, "p@1.0.0")],
        &[
            (
                "p@1.0.0",
                &[(DepClass::Prod, "f@1.0.0"), (DepClass::Prod, "d@1.0.0")],
            ),
            (
                "f@1.0.0",
                &[(DepClass::Peer, "d@1.0.0"), (DepClass::OptionalPeer, "~b")],
            ),
            ("d@1.0.0", &[(DepClass::Peer, "b@1.0.0")]),
            ("b@1.0.0", &[]),
        ],
        &[],
    );
    let refusals = placement_refusals(&graph);
    let [
        ResolveRefusal::OptionalPeerExposed {
            at: Exposure::Beside { via, via_class },
            ..
        },
    ] = &refusals[..]
    else {
        panic!("{refusals:?}");
    };
    assert_eq!(*via, id("d@1.0.0"));
    assert_eq!(*via_class, DepClass::Peer);
}

/// The root's view takes root slots before the dependents count: `d`'s
/// peer `x@2` sits beside `d` at the top though `x@1` has more dependents,
/// and `x@1` nests under each of its requirers.
#[test]
fn the_roots_view_takes_the_root_slot_before_the_count() {
    let graph = hand_graph(
        &[
            (DepClass::Prod, "c@1.0.0"),
            (DepClass::Prod, "d@1.0.0"),
            (DepClass::Prod, "e@1.0.0"),
        ],
        &[
            ("c@1.0.0", &[(DepClass::Prod, "x@1.0.0")]),
            ("d@1.0.0", &[(DepClass::Peer, "x@2.0.0")]),
            ("e@1.0.0", &[(DepClass::Prod, "x@1.0.0")]),
            ("x@1.0.0", &[]),
            ("x@2.0.0", &[]),
        ],
        &[],
    );
    assert!(placement_refusals(&graph).is_empty());
    assert_eq!(
        listing(&placed(&graph)),
        [
            "/c=c@1.0.0",
            "/c/x=x@1.0.0",
            "/d=d@1.0.0",
            "/e=e@1.0.0",
            "/e/x=x@1.0.0",
            "/x=x@2.0.0",
        ]
    );
}

// --- The search behind the property's two-sided check ----------------------

/// On the minimatch graph the search finds a tree, inside the rules too,
/// and the rules' root slots, restated in the search, are the placer's.
#[tokio::test]
async fn the_search_finds_the_placers_tree_shape() {
    let (graph, tree) = minimatch_graph().await;
    for root in [SearchRoot::Free, SearchRoot::Rules] {
        assert!(
            matches!(search_tree(&graph, root, 10_000), Search::Found(_)),
            "{root:?}"
        );
    }
    let slots: Vec<String> = rule_root_slots(&graph)
        .into_iter()
        .map(|(name, id)| format!("/{name}={id}"))
        .collect();
    let at_root: Vec<String> = listing(&tree)
        .into_iter()
        .filter(|line| line.matches('/').count() == 1)
        .collect();
    assert_eq!(slots, at_root);
}

/// The root requires the name an optional peer must not reach: the search
/// finds no tree at all.
#[tokio::test]
async fn the_search_finds_no_tree_for_a_hidden_name_the_root_requires() {
    let registry = FixtureRegistry::new()
        .publish("yaml", "1.10.0", rel())
        .publish(
            "vite",
            "8.0.0",
            rel().dep(DepClass::OptionalPeer, "yaml", "^2.4.2"),
        );
    let (graph, _) = refused(
        &registry,
        vec![prod("vite", "^8.0.0"), prod("yaml", "^1.0.0")],
        &[],
    )
    .await;
    assert!(matches!(
        search_tree(&graph, SearchRoot::Free, 10_000),
        Search::NoTree
    ));
}

/// A tree that needs a copy pushed under its dependent: the search finds
/// it, within the rules too. `d`'s peer `x@2` must sit beside `d` under
/// `a`, so `c@1` (under `a`, which `c@2` keeps from the top) takes its own
/// `x@1` under itself.
#[test]
fn the_search_finds_a_tree_that_needs_a_push_down() {
    let graph = hand_graph(
        &[
            (DepClass::Prod, "a@1.0.0"),
            (DepClass::Prod, "c@2.0.0"),
            (DepClass::Prod, "x@1.0.0"),
        ],
        &[
            (
                "a@1.0.0",
                &[(DepClass::Prod, "c@1.0.0"), (DepClass::Prod, "d@1.0.0")],
            ),
            ("c@1.0.0", &[(DepClass::Prod, "x@1.0.0")]),
            ("c@2.0.0", &[]),
            ("d@1.0.0", &[(DepClass::Peer, "x@2.0.0")]),
            ("x@1.0.0", &[]),
            ("x@2.0.0", &[]),
        ],
        &[],
    );
    for root in [SearchRoot::Rules, SearchRoot::Free] {
        assert!(
            matches!(search_tree(&graph, root, 10_000), Search::Found(_)),
            "{root:?}"
        );
    }
    assert!(placement_refusals(&graph).is_empty());
}

/// A tree exists only with `d`, a name with one instance, nested rather
/// than flat: flat, `b` (hidden from `e@1`) must nest under `d`, and every
/// place `b` can see `e@1` from lets `e@1` see `b`. Placement's rules hold
/// no tree, so the resolver refuses the graph as having no layout, naming
/// `e@1`'s optional peer.
#[tokio::test]
async fn a_tree_outside_the_root_slot_rule_is_refused_not_built() {
    let registry = FixtureRegistry::new()
        .publish(
            "e",
            "1.0.0",
            rel().dep(DepClass::OptionalPeer, "b", "^2.0.0"),
        )
        .publish("e", "2.0.0", rel().dep(DepClass::Prod, "d", "^1.0.0"))
        .publish("d", "1.0.0", rel().dep(DepClass::Prod, "b", "^1.0.0"))
        .publish("b", "1.0.0", rel().dep(DepClass::Prod, "e", "^1.0.0"));
    let (graph, refusals) =
        refused(&registry, vec![prod("e", "^2.0.0")], &[("e", &["1", "2"])]).await;
    let [
        ResolveRefusal::NoLayout {
            peers,
            bound,
            violations,
        },
    ] = &refusals[..]
    else {
        panic!("{refusals:?}");
    };
    let peers: Vec<(String, Requirer<ToyScheme, String>)> = peers
        .iter()
        .map(|(name, peer)| (name.clone(), peer.requirer.clone()))
        .collect();
    assert_eq!(
        peers,
        [("b".to_string(), Requirer::Instance(id("e@1.0.0")))]
    );
    assert!(!violations.is_empty());
    assert!(bound.is_empty());
    assert!(matches!(
        search_tree(&graph, SearchRoot::Rules, 10_000),
        Search::NoTree
    ));
    let Search::Found(found) = search_tree(&graph, SearchRoot::Free, 10_000) else {
        panic!("no tree outside the rules");
    };
    assert_eq!(
        listing(&found),
        [
            "/e=e@2.0.0",
            "/e/d=d@1.0.0",
            "/e/d/b=b@1.0.0",
            "/e/e=e@1.0.0"
        ]
    );
    let (_, excused) = place_checked(&graph);
    assert_eq!(excused, Some(Unplaceable::OutsideRules));
}

// --- The check, one rule broken at a time ----------------------------------

async fn minimatch_graph() -> (Graph, Tree) {
    let graph = resolved(
        &minimatch_registry(),
        vec![
            prod("glob", "^7.0.0"),
            prod("eslint", "^9.0.0"),
            prod("ts-eslint", "^8.0.0"),
            prod("braces", "^3.0.0"),
        ],
        MINIMATCH_SLOTS,
    )
    .await;
    let tree = placed(&graph);
    (graph, tree)
}

#[tokio::test]
async fn the_check_refuses_two_instances_on_one_path() {
    let (graph, mut twice) = minimatch_graph().await;
    twice.copies.push(PlacedCopy {
        path: InstallPath::new("node_modules/minimatch"),
        instance: id("minimatch@10.0.3"),
    });
    let found = violations(&graph, &twice);
    assert!(
        matches!(&found[..], [V::SharedPath { instances, .. }] if instances.len() == 2),
        "{found:?}"
    );
}

#[tokio::test]
async fn the_check_refuses_a_path_not_for_its_name() {
    let (graph, mut bad) = minimatch_graph().await;
    for copy in &mut bad.copies {
        if copy.path.as_str() == "node_modules/braces" {
            copy.path = InstallPath::new("node_modules/glob/node_modules/braces/x");
        }
    }
    let found = violations(&graph, &bad);
    assert!(
        found.iter().any(|v| matches!(v, V::BadPath { .. })),
        "{found:?}"
    );
}

#[tokio::test]
async fn the_check_refuses_an_orphan() {
    let (graph, tree) = minimatch_graph().await;
    let orphan = with(&tree, "/nowhere/braces", Some("braces@3.0.0"));
    let found = violations(&graph, &orphan);
    assert!(found.iter().any(|v| matches!(v, V::Orphan { path } if path.as_str() == "node_modules/nowhere/node_modules/braces")), "{found:?}");
}

#[tokio::test]
async fn the_check_refuses_an_instance_outside_the_graph() {
    let (graph, tree) = minimatch_graph().await;
    let unknown = with(&tree, "/braces", Some("braces@9.9.9"));
    let found = violations(&graph, &unknown);
    assert!(
        found.iter().any(|v| matches!(v, V::UnknownInstance { .. })),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|v| matches!(v, V::Unplaced { instance } if *instance == id("braces@3.0.0"))),
        "{found:?}"
    );
}

#[tokio::test]
async fn the_check_refuses_an_unplaced_instance_and_a_wrong_target() {
    let (graph, tree) = minimatch_graph().await;
    let found = violations(&graph, &with(&tree, "/ts-eslint/minimatch", None));
    assert!(
        matches!(
            &found[..],
            [V::Unplaced { .. }, V::WrongTarget { dependent, reached: Some(reached), .. }, V::Unreached { .. }]
                if dependent.as_str() == "node_modules/ts-eslint" && *reached == id("minimatch@3.1.2")
        ),
        "{found:?}"
    );
}

#[tokio::test]
async fn the_check_refuses_a_copy_no_dependent_reaches() {
    let (graph, tree) = minimatch_graph().await;
    let extra = with(
        &tree,
        "/glob/brace-expansion",
        Some("brace-expansion@1.1.12"),
    );
    let found = violations(&graph, &extra);
    assert!(
        matches!(&found[..], [V::Unreached { path, .. }] if path.as_str() == "node_modules/glob/node_modules/brace-expansion"),
        "{found:?}"
    );
}

/// The prune drops an orphan cycle the placer builds: `e@2` and `f@2` take
/// root slots, then `a`'s own `e@1` and `f@1` push them under `d@2` (whose
/// dependency `e@2` is), and the root's `e@2` and `f@2`, reaching only each
/// other, go. The search finds a tree within the rules too.
#[test]
fn the_prune_drops_an_orphan_cycle_left_by_a_push_down() {
    let graph = hand_graph(
        &[(DepClass::Prod, "a@1.0.0"), (DepClass::Prod, "d@1.0.0")],
        &[
            (
                "a@1.0.0",
                &[
                    (DepClass::Prod, "d@2.0.0"),
                    (DepClass::Prod, "e@1.0.0"),
                    (DepClass::Prod, "f@1.0.0"),
                ],
            ),
            ("d@1.0.0", &[]),
            ("d@2.0.0", &[(DepClass::Prod, "e@2.0.0")]),
            ("e@1.0.0", &[]),
            ("e@2.0.0", &[(DepClass::Prod, "f@2.0.0")]),
            ("f@1.0.0", &[]),
            ("f@2.0.0", &[(DepClass::Prod, "e@2.0.0")]),
        ],
        &[],
    );
    let (tree, excused) = place_checked(&graph);
    assert_eq!(excused, None);
    assert_eq!(
        listing(&tree),
        [
            "/a=a@1.0.0",
            "/a/d=d@2.0.0",
            "/a/d/e=e@2.0.0",
            "/a/d/e/f=f@2.0.0",
            "/a/e=e@1.0.0",
            "/a/f=f@1.0.0",
            "/d=d@1.0.0",
        ]
    );
    assert!(matches!(
        search_tree(&graph, SearchRoot::Rules, 10_000),
        Search::Found(_)
    ));
}

/// Two copies that reach only each other, inside a package that needs
/// neither: reached from nothing the root reaches, so unreached, though
/// each is some copy's target.
#[test]
fn the_check_refuses_an_orphan_cycle() {
    let graph = hand_graph(
        &[
            (DepClass::Prod, "a@1.0.0"),
            (DepClass::Prod, "p@1.0.0"),
            (DepClass::Prod, "q@1.0.0"),
        ],
        &[
            ("a@1.0.0", &[]),
            ("p@1.0.0", &[(DepClass::Prod, "q@1.0.0")]),
            ("q@1.0.0", &[(DepClass::Prod, "p@1.0.0")]),
        ],
        &[],
    );
    let tree = placed(&graph);
    let tree = with(
        &with(&tree, "/a/p", Some("p@1.0.0")),
        "/a/q",
        Some("q@1.0.0"),
    );
    let found = violations(&graph, &tree);
    let unreached: Vec<&str> = found
        .iter()
        .filter_map(|v| match v {
            V::Unreached { path, .. } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        unreached,
        [
            "node_modules/a/node_modules/p",
            "node_modules/a/node_modules/q"
        ],
        "{found:?}"
    );
}

// --- The host filter over hand-built graphs --------------------------------

/// A hand-built graph: the root's edges and each instance's, by class and
/// target id (`~name` an unsatisfied optional peer, `-name` a dropped
/// optional dependency); `darwin` instances are off a Linux host.
fn hand_graph(
    root: &[(DepClass, &str)],
    nodes: &[(&str, &[(DepClass, &str)])],
    darwin: &[&str],
) -> Graph {
    let edges = |list: &[(DepClass, &str)]| -> EdgeMap<ToyScheme, String> {
        let mut map: EdgeMap<ToyScheme, String> = BTreeMap::new();
        for (class, target) in list {
            let (name, target) = match target.split_at(1) {
                ("~", name) => (
                    name.to_string(),
                    EdgeTarget::Absent(Absence::Unsatisfied {
                        selected: Vec::new(),
                    }),
                ),
                ("-", name) => (
                    name.to_string(),
                    EdgeTarget::Absent(Absence::Dropped(DropReason::NoVersion { range: tr("*") })),
                ),
                _ => {
                    let target = id(target);
                    (target.name.clone(), EdgeTarget::Instance(target))
                }
            };
            map.entry(*class).or_default().insert(
                name,
                ResolvedEdge {
                    spec: Spec::Range(tr("*")),
                    target,
                },
            );
        }
        map
    };
    let instances = nodes
        .iter()
        .map(|(text, out)| {
            let platform = if darwin.contains(text) {
                PlatformAxes {
                    os: vec![PlatformToken::Is(Os::from_npm("darwin"))],
                    ..PlatformAxes::default()
                }
            } else {
                PlatformAxes::default()
            };
            (
                id(text),
                Instance {
                    origin: Origin::New,
                    manifest: Arc::new(Manifest {
                        deps: Vec::new(),
                        platform,
                        bins: BTreeMap::new(),
                        extra: (),
                    }),
                    edges: edges(out),
                },
            )
        })
        .collect();
    Resolution {
        root: edges(root),
        instances,
        notes: Vec::new(),
    }
}

fn artifact_of(
    id: &InstanceId<ToyScheme, String>,
    _: &Manifest<ToyScheme, String, ()>,
) -> Result<Artifact, String> {
    if id.name == "refused" {
        return Err("no artifact".into());
    }
    Ok(Artifact {
        content_hash: integrity_of(id.to_string().as_bytes()),
        resolved: format!("https://registry.example/{id}.tgz"),
        has_install_script: id.name == "scripted",
    })
}

fn plan_paths(plan: &crate::InstallPlan) -> Vec<&str> {
    plan.placements.iter().map(|p| p.path.as_str()).collect()
}

/// The flags by path, as `d o x p e` letters for the flags set.
fn flag_letters(graph: &Graph, tree: &Tree) -> Vec<String> {
    copy_flags(graph, tree)
        .iter()
        .map(|(path, f)| {
            let mut letters = String::new();
            for (set, letter) in [
                (f.dev, 'd'),
                (f.optional, 'o'),
                (f.dev_optional, 'x'),
                (f.peer, 'p'),
                (f.extraneous, 'e'),
            ] {
                if set {
                    letters.push(letter);
                }
            }
            format!("{}:{letters}", short(path.as_str()))
        })
        .collect()
}

/// A dropped optional dependency whose name resolves to another line's
/// copy is an edge to that copy, as arborist walks it: `p`'s dropped `x`
/// reaches the `x@1` only the dev dependency `d` needs, so `x@1` is no
/// longer dev-only but `devOptional` (dev through `d`, optional through
/// `p`'s edge).
#[test]
fn a_dropped_optional_edge_that_resolves_to_a_copy_clears_its_flags() {
    let graph = |dropped: bool| {
        let p: &[(DepClass, &str)] = if dropped {
            &[(DepClass::Optional, "-x")]
        } else {
            &[]
        };
        hand_graph(
            &[(DepClass::Dev, "d@1.0.0"), (DepClass::Prod, "p@1.0.0")],
            &[
                ("d@1.0.0", &[(DepClass::Prod, "x@1.0.0")]),
                ("p@1.0.0", p),
                ("x@1.0.0", &[]),
            ],
            &[],
        )
    };
    let without = graph(false);
    assert_eq!(
        flag_letters(&without, &placed(&without)),
        ["/d:d", "/p:", "/x:d"]
    );
    let with_dropped = graph(true);
    assert_eq!(
        flag_letters(&with_dropped, &placed(&with_dropped)),
        ["/d:d", "/p:", "/x:x"]
    );
}

#[test]
fn flags_follow_every_path_from_the_root() {
    let graph = hand_graph(
        &[
            (DepClass::Prod, "a@1.0.0"),
            (DepClass::Dev, "d@1.0.0"),
            (DepClass::Optional, "o@1.0.0"),
        ],
        &[
            ("a@1.0.0", &[(DepClass::Peer, "pp@1.0.0")]),
            (
                "d@1.0.0",
                &[(DepClass::Prod, "x@1.0.0"), (DepClass::Prod, "dd@1.0.0")],
            ),
            (
                "o@1.0.0",
                &[(DepClass::Prod, "x@1.0.0"), (DepClass::Prod, "oo@1.0.0")],
            ),
            ("pp@1.0.0", &[]),
            ("x@1.0.0", &[]),
            ("dd@1.0.0", &[]),
            ("oo@1.0.0", &[]),
        ],
        &[],
    );
    let tree = placed(&graph);
    assert_eq!(
        flag_letters(&graph, &tree),
        ["/a:", "/d:d", "/dd:d", "/o:o", "/oo:o", "/pp:p", "/x:x"]
    );
    let host = host_linux_x64_glibc();
    let paths = |omit: &[Omit]| {
        plan_paths(&host_plan(&graph, &tree, &host, omit, artifact_of).unwrap())
            .into_iter()
            .map(short)
            .collect::<Vec<_>>()
    };
    assert_eq!(paths(&[]), ["/a", "/d", "/dd", "/o", "/oo", "/pp", "/x"]);
    assert_eq!(paths(&[Omit::Dev]), ["/a", "/o", "/oo", "/pp", "/x"]);
    assert_eq!(paths(&[Omit::Optional]), ["/a", "/d", "/dd", "/pp", "/x"]);
    assert_eq!(paths(&[Omit::Dev, Omit::Optional]), ["/a", "/pp"]);
    assert_eq!(paths(&[Omit::Peer]), ["/a", "/d", "/dd", "/o", "/oo", "/x"]);
}

/// An optional copy the host can't run makes inert itself, its dependents
/// up to the optional edge, and what only they reach; a required one off
/// the host refuses, unless it is omitted.
#[test]
fn an_off_host_optional_is_skipped_with_its_set_and_a_required_one_refuses() {
    let graph = hand_graph(
        &[
            (DepClass::Prod, "a@1.0.0"),
            (DepClass::Optional, "o@1.0.0"),
            (DepClass::Dev, "devonly@1.0.0"),
        ],
        &[
            ("a@1.0.0", &[(DepClass::Prod, "shared@1.0.0")]),
            (
                "o@1.0.0",
                &[
                    (DepClass::Prod, "native@1.0.0"),
                    (DepClass::Prod, "shared@1.0.0"),
                    (DepClass::Prod, "only-o@1.0.0"),
                ],
            ),
            ("native@1.0.0", &[]),
            ("shared@1.0.0", &[]),
            ("only-o@1.0.0", &[]),
            ("devonly@1.0.0", &[(DepClass::Prod, "mac@1.0.0")]),
            ("mac@1.0.0", &[]),
        ],
        &["native@1.0.0", "mac@1.0.0"],
    );
    let tree = placed(&graph);
    let host = host_linux_x64_glibc();
    let refused = host_plan(&graph, &tree, &host, &[], artifact_of).unwrap_err();
    assert!(
        matches!(&refused[..], [HostRefusal::PlatformRequired { path, .. }] if path.as_str() == "node_modules/mac"),
        "{refused:?}"
    );
    let plan = host_plan(&graph, &tree, &host, &[Omit::Dev], artifact_of).unwrap();
    assert_eq!(plan_paths(&plan), ["node_modules/a", "node_modules/shared"]);
    let skipped: Vec<&str> = plan.skipped.iter().map(InstallPath::as_str).collect();
    assert_eq!(
        skipped,
        [
            "node_modules/native",
            "node_modules/o",
            "node_modules/only-o"
        ]
    );
}

/// The artifact closure names each installed copy's tarball: one fetch per
/// content hash however many copies, scripts reported, a refusal per copy.
#[test]
fn the_plan_takes_its_artifacts_from_the_ecosystem() {
    let graph = hand_graph(
        &[
            (DepClass::Prod, "a@1.0.0"),
            (DepClass::Prod, "b@1.0.0"),
            (DepClass::Prod, "c@2.0.0"),
            (DepClass::Prod, "scripted@1.0.0"),
        ],
        &[
            ("a@1.0.0", &[(DepClass::Prod, "c@1.0.0")]),
            ("b@1.0.0", &[(DepClass::Prod, "c@1.0.0")]),
            ("c@1.0.0", &[]),
            ("c@2.0.0", &[]),
            ("scripted@1.0.0", &[]),
        ],
        &[],
    );
    let tree = placed(&graph);
    let plan = host_plan(&graph, &tree, &host_linux_x64_glibc(), &[], artifact_of).unwrap();
    assert_eq!(
        plan_paths(&plan),
        [
            "node_modules/a",
            "node_modules/b",
            "node_modules/c",
            "node_modules/scripted",
            "node_modules/a/node_modules/c",
            "node_modules/b/node_modules/c",
        ]
    );
    assert_eq!(plan.fetch_set.len(), 5);
    assert_eq!(plan.placements[4].integrity, plan.placements[5].integrity);
    assert_eq!(plan.placements[4].version.as_deref(), Some("1.0.0"));
    let scripts: Vec<&str> = plan
        .skipped_scripts
        .iter()
        .map(InstallPath::as_str)
        .collect();
    assert_eq!(scripts, ["node_modules/scripted"]);

    let refusing = hand_graph(
        &[(DepClass::Prod, "refused@1.0.0")],
        &[("refused@1.0.0", &[])],
        &[],
    );
    let refused = host_plan(
        &refusing,
        &placed(&refusing),
        &host_linux_x64_glibc(),
        &[],
        artifact_of,
    )
    .unwrap_err();
    assert!(
        matches!(&refused[..], [HostRefusal::Artifact { error, .. }] if error == "no artifact")
    );
}

/// An unsatisfied optional peer's absent edge is no need of the name.
#[test]
fn an_absent_edge_needs_nothing() {
    let mut graph = hand_graph(&[(DepClass::Prod, "a@1.0.0")], &[("a@1.0.0", &[])], &[]);
    if let Some(a) = graph.instances.get_mut(&id("a@1.0.0")) {
        a.edges.entry(DepClass::OptionalPeer).or_default().insert(
            "gone".to_string(),
            ResolvedEdge {
                spec: Spec::Range(tr("^1.0.0")),
                target: EdgeTarget::Absent(Absence::NotRequired),
            },
        );
    }
    assert_eq!(listing(&placed(&graph)), ["/a=a@1.0.0"]);
}
