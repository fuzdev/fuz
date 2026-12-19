//! The resolver core over the toy registry. Every successful resolve also
//! passes `check_invariants`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::*;
use crate::test_support::{
    FixtureError, FixtureRegistry, ToyPattern, ToyRelease, ToyScheme, toy_bad_name, toy_dep,
    toy_dep_spec, toy_invalid, tr, tv,
};
use fuz_crypto::ContentHash;

type Input = ResolveInput<ToyScheme, String, (), ToyPattern>;
type Output = Resolution<ToyScheme, String, ()>;
type Error = ResolveError<FixtureError, ToyScheme, String>;
type ToyRefused = Refused<ToyScheme, String>;

const DAY: u64 = 24 * 60 * 60;

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(100 * DAY)
}

/// Published an hour ago: inside a one-day cooldown.
fn young() -> SystemTime {
    now() - Duration::from_hours(1)
}

fn rel() -> ToyRelease {
    ToyRelease::new()
}

fn input(root: Vec<Dependency<ToyScheme, String>>) -> Input {
    ResolveInput {
        root,
        policy: Policy::none(),
        preference: BTreeMap::new(),
        routes: BTreeMap::new(),
        unlock: BTreeSet::new(),
        now: now(),
    }
}

fn with_policy(mut input: Input, allow: &[(&str, &[&str])], days: u32, exempt: &[&str]) -> Input {
    input.policy = Policy::new(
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
            days,
            exempt: exempt
                .iter()
                .map(|p| (ToyPattern::parse(p), Evidence::Name))
                .collect(),
        },
    )
    .unwrap();
    input
}

fn prod(name: &str, range: &str) -> Dependency<ToyScheme, String> {
    toy_dep(DepClass::Prod, name, range)
}

/// Resolve, holding a graph to its input and its placement: a resolved
/// graph places with no violation, and a placement refusal is confirmed on
/// the graph it refused (settled again without the refusal) by the
/// exhaustive search ([`crate::test_support::confirm_placement_refusals`]).
async fn run(registry: &FixtureRegistry, input: &Input) -> Result<Output, Error> {
    let result = resolve(registry, input, 4).await;
    match &result {
        Ok(resolution) => {
            check_invariants(input, resolution).unwrap();
            let (tree, excused) = crate::test_support::place_checked(resolution);
            assert!(
                excused.is_none(),
                "a resolved graph that doesn't place ({excused:?}): {tree:?}"
            );
        }
        Err(ResolveError::Refused(refused))
            if refused.refusals.iter().any(is_placement_refusal) =>
        {
            let graph = resolve_unplaced(registry, input, 4).await.unwrap();
            check_invariants(input, &graph).unwrap();
            crate::test_support::confirm_placement_refusals(&graph, &refused.refusals);
        }
        Err(_) => {}
    }
    result
}

const fn is_placement_refusal(refusal: &ResolveRefusal<ToyScheme, String>) -> bool {
    matches!(
        refusal,
        ResolveRefusal::OptionalPeerExposed { .. }
            | ResolveRefusal::TopSlotConflict { .. }
            | ResolveRefusal::NoLayout { .. }
    )
}

async fn resolved(registry: &FixtureRegistry, input: &Input) -> Output {
    match run(registry, input).await {
        Ok(resolution) => resolution,
        Err(e) => panic!("expected a resolution, got {e:?}"),
    }
}

async fn refuse(registry: &FixtureRegistry, input: &Input) -> ToyRefused {
    match run(registry, input).await {
        Err(ResolveError::Refused(refused)) => *refused,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn picked(resolution: &Output) -> Vec<String> {
    resolution
        .instances
        .keys()
        .map(ToString::to_string)
        .collect()
}

fn target<'a>(
    edges: &'a EdgeMap<ToyScheme, String>,
    class: DepClass,
    name: &str,
) -> &'a EdgeTarget<ToyScheme, String> {
    &edges[&class][name].target
}

fn instance_edges<'a>(resolution: &'a Output, id: &str) -> &'a EdgeMap<ToyScheme, String> {
    let (name, version) = id.split_once('@').unwrap();
    &resolution.instances[&InstanceId {
        name: name.to_string(),
        version: tv(version),
    }]
        .edges
}

fn slots(texts: &[&str]) -> Vec<Slot<ToyScheme>> {
    texts
        .iter()
        .map(|t| ToyScheme::parse_slot(t).unwrap())
        .collect()
}

fn kinds(refused: &ToyRefused) -> Vec<&'static str> {
    refused
        .refusals
        .iter()
        .map(|r| match r {
            ResolveRefusal::RangeUnsatisfiable { .. } => "range_unsatisfiable",
            ResolveRefusal::RangeInvalid { .. } => "range_invalid",
            ResolveRefusal::NameInvalid { .. } => "name_invalid",
            ResolveRefusal::NotRegistrySpec { .. } => "non_registry_spec",
            ResolveRefusal::TagSpec { .. } => "tag_spec",
            ResolveRefusal::LineConflict { .. } => "line_conflict",
            ResolveRefusal::RangeConflict { .. } => "range_conflict",
            ResolveRefusal::PeerConflict { .. } => "peer_conflict",
            ResolveRefusal::PeerNeedsContext { .. } => "peer_needs_context",
            ResolveRefusal::Cooldown { .. } => "cooldown",
            ResolveRefusal::Unsettled { .. } => "resolution_unsettled",
            ResolveRefusal::OptionalPeerExposed { .. } => "optional_peer_exposed",
            ResolveRefusal::TopSlotConflict { .. } => "top_slot_conflict",
            ResolveRefusal::NoLayout { .. } => "no_layout",
        })
        .collect()
}

// --- selection and the fixpoint --------------------------------------------

#[tokio::test]
async fn a_later_exact_pin_moves_an_earlier_pick_down() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("a", "1.2.0", rel())
        .publish("q", "1.0.0", rel().dep(DepClass::Prod, "p", "^1.0.0"))
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "a", "1.0.0"));
    let resolution = resolved(
        &registry,
        &input(vec![prod("a", "^1.0.0"), prod("q", "^1.0.0")]),
    )
    .await;
    assert_eq!(picked(&resolution), ["a@1.0.0", "p@1.0.0", "q@1.0.0"]);
    assert!(matches!(
        target(&resolution.root, DepClass::Prod, "a"),
        EdgeTarget::Instance(i) if i.version == tv("1.0.0")
    ));
    // a@1.2.0 was selected, then dropped: verified only what stayed.
    assert_eq!(registry.calls("a").verify, 1);
}

#[tokio::test]
async fn selections_that_keep_undoing_each_other_refuse_as_unsettled() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("a", "2.0.0", rel().dep(DepClass::Prod, "b", "1.0.0"))
        .publish("b", "1.0.0", rel())
        .publish("b", "2.0.0", rel().dep(DepClass::Prod, "a", "1.0.0"));
    let refused = refuse(
        &registry,
        &input(vec![prod("a", ">=1.0.0"), prod("b", ">=1.0.0")]),
    )
    .await;
    let [ResolveRefusal::Unsettled { changing }] = &refused.refusals[..] else {
        panic!("{refused:?}");
    };
    let changing: Vec<(String, Vec<String>)> = changing
        .iter()
        .map(|c| {
            (
                c.name.clone(),
                c.versions.iter().map(ToString::to_string).collect(),
            )
        })
        .collect();
    assert_eq!(
        changing,
        [
            (
                "a".to_string(),
                vec!["1.0.0".to_string(), "2.0.0".to_string()]
            ),
            (
                "b".to_string(),
                vec!["1.0.0".to_string(), "2.0.0".to_string()]
            )
        ]
    );
}

#[tokio::test]
async fn a_self_sustaining_cycle_left_behind_is_swept() {
    let registry = FixtureRegistry::new()
        .publish("x", "1.0.0", rel())
        .publish("x", "1.1.0", rel().dep(DepClass::Prod, "c", "^1.0.0"))
        .publish("c", "1.0.0", rel().dep(DepClass::Prod, "d", "^1.0.0"))
        .publish("d", "1.0.0", rel().dep(DepClass::Prod, "c", "^1.0.0"))
        .publish("q", "1.0.0", rel().dep(DepClass::Prod, "p", "^1.0.0"))
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "x", "1.0.0"));
    let resolution = resolved(
        &registry,
        &input(vec![prod("x", "^1.0.0"), prod("q", "^1.0.0")]),
    )
    .await;
    assert_eq!(picked(&resolution), ["p@1.0.0", "q@1.0.0", "x@1.0.0"]);
    // The cycle was selected on the way (it kept itself alive).
    assert_eq!(registry.calls("d").versions, 1);
    assert_eq!(registry.calls("c").verify, 0);
}

/// An optional peer's edge keeps nothing alive: it binds only to a name
/// something else requires, so a cycle left behind that only an optional
/// peer reaches is swept, and the peer is never required.
#[tokio::test]
async fn a_cycle_only_an_optional_peer_reaches_is_swept() {
    let registry = FixtureRegistry::new()
        .publish("x", "1.0.0", rel())
        .publish("x", "1.1.0", rel().dep(DepClass::Prod, "c", "^1.0.0"))
        .publish("c", "1.0.0", rel().dep(DepClass::Prod, "d", "^1.0.0"))
        .publish("d", "1.0.0", rel().dep(DepClass::Prod, "c", "^1.0.0"))
        .publish(
            "q",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "p", "^1.0.0")
                .dep(DepClass::OptionalPeer, "c", "^1.0.0"),
        )
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "x", "1.0.0"));
    let resolution = resolved(
        &registry,
        &input(vec![prod("x", "^1.0.0"), prod("q", "^1.0.0")]),
    )
    .await;
    assert_eq!(picked(&resolution), ["p@1.0.0", "q@1.0.0", "x@1.0.0"]);
    assert!(matches!(
        target(
            instance_edges(&resolution, "q@1.0.0"),
            DepClass::OptionalPeer,
            "c"
        ),
        EdgeTarget::Absent(Absence::NotRequired)
    ));
    // The cycle was selected on the way.
    assert_eq!(registry.calls("d").versions, 1);
}

#[tokio::test]
async fn a_refusal_from_a_retracted_selection_is_not_reported() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish(
            "a",
            "1.1.0",
            rel().dep_spec(
                DepClass::Prod,
                "x",
                Spec::NotRegistry {
                    spec: "file:../x".into(),
                },
            ),
        )
        .publish("q", "1.0.0", rel().dep(DepClass::Prod, "p", "^1.0.0"))
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "a", "1.0.0"));
    let resolution = resolved(
        &registry,
        &input(vec![prod("a", "^1.0.0"), prod("q", "^1.0.0")]),
    )
    .await;
    assert_eq!(picked(&resolution), ["a@1.0.0", "p@1.0.0", "q@1.0.0"]);
}

#[tokio::test]
async fn a_source_error_on_a_name_only_a_transient_selection_needed_does_not_abort() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("a", "1.1.0", rel().dep(DepClass::Prod, "e", "^1.0.0"))
        .publish("q", "1.0.0", rel().dep(DepClass::Prod, "p", "^1.0.0"))
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "a", "1.0.0"))
        .fail("e");
    let resolution = resolved(
        &registry,
        &input(vec![prod("a", "^1.0.0"), prod("q", "^1.0.0")]),
    )
    .await;
    assert_eq!(picked(&resolution), ["a@1.0.0", "p@1.0.0", "q@1.0.0"]);
    assert_eq!(registry.calls("e").versions, 1);
}

#[tokio::test]
async fn a_source_error_the_graph_reaches_is_returned_first_by_name() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "m", "^1.0.0"))
        .fail("m")
        .fail("z");
    let result = run(
        &registry,
        &input(vec![prod("a", "^1.0.0"), prod("z", "^1.0.0")]),
    )
    .await;
    assert!(
        matches!(&result, Err(ResolveError::Source(e)) if e.name == "m"),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_failed_verification_is_the_source_error_never_an_older_version() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("a", "1.1.0", rel())
        .fail_verify("a", "1.1.0");
    let result = run(&registry, &input(vec![prod("a", "^1.0.0")])).await;
    assert!(
        matches!(&result, Err(ResolveError::Source(e)) if e.what == "verification failed"),
        "{result:?}"
    );
}

// --- the candidate order and the cooldown ----------------------------------

/// 1.0.0, 1.1.0, deprecated 1.2.0 (promoted), 1.3.0 above it, deprecated
/// 1.4.0 above it.
fn tiers(young_ones: &[&str], unknown: &[&str]) -> FixtureRegistry {
    let release = |v: &str| {
        let mut r = rel();
        if young_ones.contains(&v) {
            r = r.published(Some(young()));
        }
        if unknown.contains(&v) {
            r = r.published(None);
        }
        r
    };
    FixtureRegistry::new()
        .publish("t", "1.0.0", release("1.0.0"))
        .publish("t", "1.1.0", release("1.1.0"))
        .publish("t", "1.2.0", release("1.2.0").deprecated())
        .publish("t", "1.3.0", release("1.3.0"))
        .publish("t", "1.4.0", release("1.4.0").deprecated())
        .promote("t", "1.2.0")
}

#[tokio::test]
async fn candidates_rank_by_tier_then_newest() {
    for (range, expected, notes) in [
        // At or below the promoted version, not deprecated.
        ("^1.0.0", "1.1.0", &[][..]),
        // At or below, deprecated.
        (">=1.2.0", "1.2.0", &["deprecated"][..]),
        // Above, not deprecated.
        (">=1.3.0", "1.3.0", &["above_promoted"][..]),
        // Above, deprecated.
        (">=1.4.0", "1.4.0", &["deprecated", "above_promoted"][..]),
    ] {
        let registry = tiers(&[], &[]);
        let resolution = resolved(&registry, &input(vec![prod("t", range)])).await;
        assert_eq!(picked(&resolution), [format!("t@{expected}")], "{range}");
        let found: Vec<&str> = resolution
            .notes
            .iter()
            .map(|n| match n {
                ResolveNote::Deprecated { .. } => "deprecated",
                ResolveNote::AbovePromoted { .. } => "above_promoted",
                _ => "other",
            })
            .collect();
        assert_eq!(found, notes, "{range}");
    }
}

#[tokio::test]
async fn without_a_promoted_version_every_candidate_is_at_or_below() {
    let registry = FixtureRegistry::new()
        .publish("t", "1.0.0", rel())
        .publish("t", "2.0.0", rel())
        .publish("t", "2.1.0", rel().deprecated());
    let resolution = resolved(&registry, &input(vec![prod("t", ">=1.0.0")])).await;
    assert_eq!(picked(&resolution), ["t@2.0.0"]);
    assert!(resolution.notes.is_empty());
}

#[tokio::test]
async fn the_cooldown_moves_the_pick_inside_its_tier() {
    let registry = tiers(&["1.1.0"], &[]);
    let input = with_policy(input(vec![prod("t", "^1.0.0")]), &[], 1, &[]);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["t@1.0.0"]);
    let [ResolveNote::CooldownHeldBack { instance, held }] = &resolution.notes[..] else {
        panic!("{:?}", resolution.notes);
    };
    assert_eq!(instance.version, tv("1.0.0"));
    assert_eq!(held[0].version, tv("1.1.0"));
    assert_eq!(
        held[0].qualifies_at,
        Some(young() + Duration::from_secs(DAY))
    );
}

#[tokio::test]
async fn the_cooldown_refuses_rather_than_fall_to_a_later_tier() {
    // Both at-or-below candidates are young; the deprecated and the above
    // ones are old, and never picked.
    let registry = tiers(&["1.0.0", "1.1.0"], &[]);
    let input = with_policy(input(vec![prod("t", "^1.0.0")]), &[], 1, &[]);
    let refused = refuse(&registry, &input).await;
    let [
        ResolveRefusal::Cooldown {
            name,
            held,
            requirements,
        },
    ] = &refused.refusals[..]
    else {
        panic!("{refused:?}");
    };
    assert_eq!(name, "t");
    assert_eq!(requirements.len(), 1);
    let versions: Vec<String> = held.iter().map(|h| h.version.to_string()).collect();
    assert_eq!(versions, ["1.1.0", "1.0.0"]);
}

#[tokio::test]
async fn a_version_without_a_publish_time_is_never_a_new_selection() {
    let registry = tiers(&[], &["1.1.0"]);
    let input = with_policy(input(vec![prod("t", "^1.0.0")]), &[], 1, &[]);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["t@1.0.0"]);
    let [ResolveNote::CooldownHeldBack { held, .. }] = &resolution.notes[..] else {
        panic!("{:?}", resolution.notes);
    };
    assert_eq!(held[0].published, None);
    assert_eq!(held[0].qualifies_at, None);

    // Only unknown times in the tier: refused, not guessed.
    let registry = tiers(&[], &["1.0.0", "1.1.0"]);
    let refused = refuse(&registry, &input).await;
    assert_eq!(kinds(&refused), ["cooldown"]);
}

#[tokio::test]
async fn an_exempt_name_skips_the_cooldown() {
    let registry = FixtureRegistry::new()
        .publish("@fuzdev/a", "1.0.0", rel())
        .publish("@fuzdev/a", "1.1.0", rel().published(Some(young())));
    let input = with_policy(
        input(vec![prod("@fuzdev/a", "^1.0.0")]),
        &[],
        1,
        &["@fuzdev/*"],
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["@fuzdev/a@1.1.0"]);
    assert_eq!(registry.calls("@fuzdev/a").release_age, 0);
}

// --- prefer locked ---------------------------------------------------------

fn locked(registry: &FixtureRegistry, pins: &[(&str, &str)]) -> Preference<ToyScheme, String, ()> {
    let mut preference: Preference<ToyScheme, String, ()> = BTreeMap::new();
    for (name, version) in pins {
        preference
            .entry((*name).to_string())
            .or_default()
            .push(LockedVersion {
                version: tv(version),
                manifest: LockedManifest::Held(Arc::new(registry.manifest_of(name, version))),
            });
    }
    preference
}

#[tokio::test]
async fn locked_versions_that_still_satisfy_are_kept_with_no_source_calls() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "b", "^1.0.0"))
        .publish("a", "1.5.0", rel().dep(DepClass::Prod, "b", "^1.0.0"))
        .publish("b", "1.0.0", rel())
        .publish("b", "1.3.0", rel());
    let mut input = input(vec![prod("a", "^1.0.0")]);
    input.preference = locked(&registry, &[("a", "1.0.0"), ("b", "1.0.0")]);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["a@1.0.0", "b@1.0.0"]);
    assert!(
        resolution
            .instances
            .values()
            .all(|i| i.origin == Origin::Locked)
    );
    assert_eq!(registry.total_calls().total(), 0);

    // Unlocked, `a` is selected afresh (and verified); `b` stays.
    input.unlock.insert("a".to_string());
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["a@1.5.0", "b@1.0.0"]);
    assert_eq!(registry.calls("a").versions, 1);
    assert_eq!(registry.calls("a").verify, 1);
    assert_eq!(registry.calls("b").total(), 0);
}

/// `a` pinned to 1.0.0 (1.5.0 published) with what the lock says of it.
fn pinned_a(manifest: LockedManifest<ToyScheme, String, ()>) -> Input {
    let mut input = input(vec![prod("a", "^1.0.0")]);
    input.preference.insert(
        "a".to_string(),
        vec![LockedVersion {
            version: tv("1.0.0"),
            manifest,
        }],
    );
    input
}

fn a_registry() -> FixtureRegistry {
    FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("a", "1.5.0", rel())
}

fn an_anchor() -> ContentHash {
    ContentHash::sha512(b"a@1.0.0")
}

#[tokio::test]
async fn an_unanchored_pin_reads_its_manifest_and_is_verified() {
    let registry = a_registry();
    let input = pinned_a(LockedManifest::Unanchored);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["a@1.0.0"]);
    assert_eq!(
        resolution.instances.values().next().unwrap().origin,
        Origin::Locked
    );
    // No listing and no cooldown; the source's manifest is a new fact.
    assert_eq!(
        registry.calls("a"),
        crate::test_support::SourceCalls {
            manifest: 1,
            verify: 1,
            ..Default::default()
        }
    );
    let registry = a_registry().fail_verify("a", "1.0.0");
    match run(&registry, &input).await {
        Err(ResolveError::Source(e)) => assert_eq!(e.what, "verification failed"),
        other => panic!("expected the verification failure, got {other:?}"),
    }
}

#[tokio::test]
async fn an_anchored_pin_is_held_to_the_lock_and_not_verified() {
    let registry = a_registry();
    let input = pinned_a(LockedManifest::Anchored(an_anchor()));
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["a@1.0.0"]);
    assert_eq!(
        resolution.instances.values().next().unwrap().origin,
        Origin::Locked
    );
    assert_eq!(
        registry.calls("a"),
        crate::test_support::SourceCalls {
            manifest: 1,
            anchor: 1,
            ..Default::default()
        }
    );
    // The source's manifest disagrees with the lock: the run ends, with no
    // fresh selection in its place, and nothing that manifest declares is
    // ever read.
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "d", "^1.0.0"))
        .publish("a", "1.5.0", rel())
        .publish("d", "1.0.0", rel())
        .fail_anchor("a", "1.0.0");
    match run(&registry, &input).await {
        Err(ResolveError::Source(e)) => assert_eq!(e.what, "the lock's anchor differs"),
        other => panic!("expected the anchor failure, got {other:?}"),
    }
    assert_eq!(registry.calls("a").versions, 0);
    assert_eq!(registry.calls("a").verify, 0);
    assert_eq!(registry.calls("d").total(), 0);
}

/// An anchor mismatch ends the run even when a later round would select
/// the name afresh: round one sees only the root's `x ^1.0.0` and keeps the
/// anchored pin 1.0.0 (mismatch); round two adds `a`'s `x ^1.1.0`, which the
/// pin misses, and the fresh path picks 1.1.0. The lock and the source
/// disagreed about x@1.0.0; that must not vanish.
#[tokio::test]
async fn review_an_anchor_mismatch_is_not_outlived_by_a_fresh_pick() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "x", "^1.1.0"))
        .publish("x", "1.0.0", rel())
        .publish("x", "1.1.0", rel())
        .fail_anchor("x", "1.0.0");
    let mut input = input(vec![prod("a", "^1.0.0"), prod("x", "^1.0.0")]);
    input.preference.insert(
        "x".to_string(),
        vec![LockedVersion {
            version: tv("1.0.0"),
            manifest: LockedManifest::Anchored(an_anchor()),
        }],
    );
    let result = run(&registry, &input).await;
    assert!(
        matches!(&result, Err(ResolveError::Source(e)) if e.what == "the lock's anchor differs"),
        "{result:?}"
    );
}

/// A name in `unlock` is selected afresh and verified against the source;
/// the manifest it carries must be the source's, not the lock's held one
/// for the same version.
#[tokio::test]
async fn review_an_unlocked_name_never_takes_the_locks_manifest() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("a", "1.5.0", rel())
        .publish("z", "1.0.0", rel());
    let mut input = input(vec![prod("a", "^1.0.0")]);
    let lock_manifest = rel().dep(DepClass::Prod, "z", "^1.0.0").manifest();
    input.preference.insert(
        "a".to_string(),
        vec![LockedVersion {
            version: tv("1.5.0"),
            manifest: LockedManifest::Held(Arc::new(lock_manifest)),
        }],
    );
    input.unlock.insert("a".to_string());
    let resolution = resolved(&registry, &input).await;
    assert_eq!(
        resolution.instances.values().next().unwrap().origin,
        Origin::New
    );
    assert_eq!(picked(&resolution), ["a@1.5.0"]);
}

/// The slot path's fresh picks of versions the lock holds (`m` unlocked,
/// allowed in two lines, no one version answering both ranges): each takes
/// the source's manifest, never the lock's (whose `z` edge is never read),
/// and is verified as new.
#[tokio::test]
async fn a_fresh_slot_pick_of_a_locked_version_takes_the_sources_manifest() {
    let registry = FixtureRegistry::new()
        .publish("m", "1.0.0", rel())
        .publish("m", "2.0.0", rel())
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "m", "^2.0.0"))
        .publish("z", "1.0.0", rel());
    let mut input = input(vec![prod("m", "^1.0.0"), prod("p", "^1.0.0")]);
    let allow = BTreeMap::from([("m".to_string(), vec!["1".to_string(), "2".to_string()])]);
    input.policy = policy_from(&allow, 0).unwrap();
    let lock_manifest = Arc::new(rel().dep(DepClass::Prod, "z", "^1.0.0").manifest());
    input.preference.insert(
        "m".to_string(),
        ["1.0.0", "2.0.0"]
            .iter()
            .map(|v| LockedVersion {
                version: tv(v),
                manifest: LockedManifest::Held(Arc::clone(&lock_manifest)),
            })
            .collect(),
    );
    input.unlock.insert("m".to_string());
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["m@1.0.0", "m@2.0.0", "p@1.0.0"]);
    for (id, instance) in &resolution.instances {
        if id.name == "m" {
            assert_eq!(instance.origin, Origin::New, "{id}");
            assert!(
                instance.manifest.deps.is_empty(),
                "{id}: the lock's manifest"
            );
        }
    }
    assert_eq!(registry.calls("m").manifest, 2);
    assert_eq!(registry.calls("m").verify, 2);
    assert_eq!(registry.calls("z").total(), 0);
}

#[tokio::test]
async fn a_held_pin_reads_nothing() {
    let registry = a_registry();
    let held = LockedManifest::Held(Arc::new(registry.manifest_of("a", "1.0.0")));
    assert_eq!(
        picked(&resolved(&registry, &pinned_a(held)).await),
        ["a@1.0.0"]
    );
    assert_eq!(registry.calls("a").total(), 0);
}

#[tokio::test]
async fn a_lock_that_no_longer_satisfies_is_reselected() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("a", "2.0.0", rel());
    let mut input = input(vec![prod("a", "^2.0.0")]);
    input.preference = locked(&registry, &[("a", "1.0.0")]);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["a@2.0.0"]);
    assert_eq!(
        resolution.instances.values().next().unwrap().origin,
        Origin::New
    );
}

/// m in lines 3 and 11: the root needs ^3, p needs ^11.
fn two_lines() -> FixtureRegistry {
    FixtureRegistry::new()
        .publish("m", "3.0.0", rel())
        .publish("m", "3.1.0", rel())
        .publish("m", "11.0.0", rel())
        .publish("m", "11.2.0", rel())
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "m", "^11.0.0"))
}

#[tokio::test]
async fn locked_versions_are_kept_per_slot() {
    let registry = two_lines();
    let mut input = with_policy(
        input(vec![prod("m", "^3.0.0"), prod("p", "^1.0.0")]),
        &[("m", &["3", "11"])],
        0,
        &[],
    );
    input.preference = locked(
        &registry,
        &[("m", "3.0.0"), ("m", "11.0.0"), ("p", "1.0.0")],
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["m@3.0.0", "m@11.0.0", "p@1.0.0"]);
    assert_eq!(registry.total_calls().total(), 0);

    // One slot's lock no longer satisfies: that slot is selected afresh,
    // the other kept.
    input.root[0] = prod("m", "^3.1.0");
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["m@3.1.0", "m@11.0.0", "p@1.0.0"]);
    let origin = |v: &str| {
        resolution.instances[&InstanceId {
            name: "m".to_string(),
            version: tv(v),
        }]
            .origin
    };
    assert_eq!(
        (origin("3.1.0"), origin("11.0.0")),
        (Origin::New, Origin::Locked)
    );
}

/// An optional dependency no published version satisfies is dropped after
/// a listing, and the kept version still answers the rest: it stays, with
/// no manifest read, rather than being re-selected afresh.
#[tokio::test]
async fn a_kept_version_survives_an_optional_dropped_for_no_version() {
    let registry = FixtureRegistry::new()
        .publish("m", "1.0.0", rel())
        .publish("m", "1.1.0", rel())
        .publish("q", "1.0.0", rel().dep(DepClass::Optional, "m", "^9.0.0"));
    let mut input = input(vec![prod("m", "^1.0.0"), prod("q", "^1.0.0")]);
    input.preference = locked(&registry, &[("m", "1.0.0"), ("q", "1.0.0")]);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["m@1.0.0", "q@1.0.0"]);
    assert!(matches!(
        target(
            instance_edges(&resolution, "q@1.0.0"),
            DepClass::Optional,
            "m"
        ),
        EdgeTarget::Absent(Absence::Dropped(DropReason::NoVersion { .. }))
    ));
    assert_eq!(registry.calls("m").versions, 1);
    assert_eq!(registry.calls("m").manifest, 0);
}

/// A requirement two kept slots both answer goes where the lock's edge
/// went (the routes), not to the highest kept version: the lock wrote the
/// slot because a fresh pick routed it there by what the lock doesn't hold.
#[tokio::test]
async fn a_kept_edge_two_slots_answer_keeps_its_routed_slot() {
    let registry = two_lines().publish("q", "1.0.0", rel().dep(DepClass::Prod, "m", ">=3.0.0"));
    let mut input = with_policy(
        input(vec![
            prod("m", "^3.0.0"),
            prod("p", "^1.0.0"),
            prod("q", "^1.0.0"),
        ]),
        &[("m", &["3", "11"])],
        0,
        &[],
    );
    input.preference = locked(
        &registry,
        &[
            ("m", "3.0.0"),
            ("m", "11.0.0"),
            ("p", "1.0.0"),
            ("q", "1.0.0"),
        ],
    );
    let q = Requirer::Instance(InstanceId {
        name: "q".to_string(),
        version: tv("1.0.0"),
    });
    let q_target = |resolution: &Output| {
        target(instance_edges(resolution, "q@1.0.0"), DepClass::Prod, "m").clone()
    };
    // No route: the highest kept version that satisfies.
    let resolution = resolved(&registry, &input).await;
    assert!(
        matches!(q_target(&resolution), EdgeTarget::Instance(id) if id.version == tv("11.0.0"))
    );
    // Routed to slot 3: kept there.
    input.routes = BTreeMap::from([(
        "m".to_string(),
        BTreeMap::from([(
            q.clone(),
            Slot::Line(crate::test_support::ToyLine::Major(3)),
        )]),
    )]);
    let resolution = resolved(&registry, &input).await;
    assert!(matches!(q_target(&resolution), EdgeTarget::Instance(id) if id.version == tv("3.0.0")));
    assert_eq!(registry.total_calls().total(), 0);
    // A route whose slot no longer answers the range is ignored.
    input.routes = BTreeMap::from([(
        "m".to_string(),
        BTreeMap::from([(q, Slot::Line(crate::test_support::ToyLine::Major(7)))]),
    )]);
    let resolution = resolved(&registry, &input).await;
    assert!(
        matches!(q_target(&resolution), EdgeTarget::Instance(id) if id.version == tv("11.0.0"))
    );
}

// --- one version per package and its allowances -----------------------------

#[tokio::test]
async fn two_lines_refuse_with_the_allowance_that_accepts_them() {
    let registry = two_lines();
    let refused = refuse(
        &registry,
        &input(vec![prod("m", "^3.0.0"), prod("p", "^1.0.0")]),
    )
    .await;
    let [
        ResolveRefusal::LineConflict {
            name,
            needs,
            allowed,
            unanswered,
            entry,
        },
    ] = &refused.refusals[..]
    else {
        panic!("{refused:?}");
    };
    assert_eq!(name, "m");
    assert!(allowed.is_empty());
    assert!(unanswered.is_empty());
    assert_eq!(*entry, slots(&["3", "11"]));
    let picks: Vec<String> = needs.iter().map(|n| n.pick.to_string()).collect();
    assert_eq!(picks, ["3.1.0", "11.2.0"]);
    assert_eq!(
        refused.allowance,
        BTreeMap::from([("m".to_string(), slots(&["3", "11"]))])
    );
}

#[tokio::test]
async fn an_allowance_accepts_both_lines() {
    let registry = two_lines();
    let input = with_policy(
        input(vec![prod("m", "^3.0.0"), prod("p", "^1.0.0")]),
        &[("m", &["3", "11"])],
        0,
        &[],
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["m@3.1.0", "m@11.2.0", "p@1.0.0"]);
    assert!(matches!(
        target(instance_edges(&resolution, "p@1.0.0"), DepClass::Prod, "m"),
        EdgeTarget::Instance(i) if i.version == tv("11.2.0")
    ));
}

#[tokio::test]
async fn a_range_goes_to_the_slot_of_its_own_pick_not_the_highest() {
    // `>=3.0.0 <12.0.0` alone picks 11.2.0, the newest; `^3 || ^11` too.
    // With the promoted version on line 3, its own pick is on line 3.
    let registry = two_lines().promote("m", "3.1.0").publish(
        "r",
        "1.0.0",
        rel().dep(DepClass::Prod, "m", "^3.0.0 || ^11.0.0"),
    );
    let input = with_policy(
        input(vec![
            prod("m", "~3.0.0"),
            prod("p", "^1.0.0"),
            prod("r", "^1.0.0"),
        ]),
        &[("m", &["3", "11"])],
        0,
        &[],
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(
        picked(&resolution),
        ["m@3.0.0", "m@11.2.0", "p@1.0.0", "r@1.0.0"]
    );
    assert!(matches!(
        target(instance_edges(&resolution, "r@1.0.0"), DepClass::Prod, "m"),
        EdgeTarget::Instance(i) if i.version == tv("3.0.0")
    ));
}

#[tokio::test]
async fn an_allowance_too_narrow_refuses_with_a_widened_entry_of_used_slots() {
    let registry = two_lines().publish("m", "10.0.0", rel());
    let input = with_policy(
        input(vec![prod("m", "^3.0.0"), prod("p", "^1.0.0")]),
        &[("m", &["3", "10"])],
        0,
        &[],
    );
    let refused = refuse(&registry, &input).await;
    let [
        ResolveRefusal::LineConflict {
            allowed,
            unanswered,
            entry,
            ..
        },
    ] = &refused.refusals[..]
    else {
        panic!("{refused:?}");
    };
    assert_eq!(*allowed, slots(&["3", "10"]));
    // `p`'s `^11` is what no allowed slot answers; the root's `^3` is.
    let unanswered: Vec<String> = unanswered
        .iter()
        .map(|r| format!("{:?} {}", r.requirer, r.range))
        .collect();
    assert_eq!(unanswered.len(), 1, "{unanswered:?}");
    assert!(unanswered[0].contains("\"p\""), "{unanswered:?}");
    // Line 10 answers nothing: the entry leaves it out.
    assert_eq!(*entry, slots(&["3", "11"]));
}

#[tokio::test]
async fn a_conflict_inside_one_line_refuses_with_the_exact_versions() {
    // playwright pins fsevents exactly, vite asks `~2.3.3`.
    let registry = FixtureRegistry::new()
        .publish("fsevents", "2.3.2", rel())
        .publish("fsevents", "2.3.3", rel())
        .publish("fsevents", "2.3.5", rel())
        .publish(
            "pw",
            "1.0.0",
            rel().dep(DepClass::Optional, "fsevents", "2.3.2"),
        )
        .publish(
            "vite",
            "1.0.0",
            rel().dep(DepClass::Optional, "fsevents", "~2.3.3"),
        );
    let root = vec![prod("pw", "^1.0.0"), prod("vite", "^1.0.0")];
    let refused = refuse(&registry, &input(root.clone())).await;
    let [ResolveRefusal::RangeConflict { entry, .. }] = &refused.refusals[..] else {
        panic!("{refused:?}");
    };
    assert_eq!(*entry, slots(&["2.3.2", "2.3.5"]));

    let input = with_policy(input(root), &[("fsevents", &["2.3.2", "2.3.5"])], 0, &[]);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(
        picked(&resolution),
        ["fsevents@2.3.2", "fsevents@2.3.5", "pw@1.0.0", "vite@1.0.0"]
    );
}

#[tokio::test]
async fn an_allowance_one_version_made_unnecessary_is_a_note() {
    let registry = two_lines();
    let input = with_policy(
        input(vec![prod("m", "^3.0.0")]),
        &[("m", &["3", "11"])],
        0,
        &[],
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["m@3.1.0"]);
    assert!(matches!(
        &resolution.notes[..],
        [ResolveNote::UnusedAllowance { name, .. }] if name == "m"
    ));
}

#[tokio::test]
async fn one_run_collects_every_conflict_as_if_each_entry_were_pasted() {
    // Two independent conflicts; past them, resolution goes on (k is only
    // reached through m@11).
    let registry = two_lines()
        .publish("m", "11.3.0", rel().dep(DepClass::Prod, "k", "^1.0.0"))
        .publish("k", "1.0.0", rel().dep(DepClass::Prod, "bad", "^1.0.0"))
        .publish("bad", "1.0.0", rel().bad_name(DepClass::Prod, "Bad Name"))
        .publish("fsevents", "2.3.2", rel())
        .publish("fsevents", "2.3.5", rel())
        .publish(
            "pw",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "fsevents", "2.3.2")
                .dep(DepClass::Prod, "m", "^11.0.0"),
        );
    let refused = refuse(
        &registry,
        &input(vec![
            prod("fsevents", "~2.3.3"),
            prod("m", "^3.0.0"),
            prod("pw", "^1.0.0"),
        ]),
    )
    .await;
    // By name: bad@1.0.0's own edge, then fsevents, then m.
    assert_eq!(
        kinds(&refused),
        ["name_invalid", "range_conflict", "line_conflict"]
    );
    assert_eq!(
        refused.allowance,
        BTreeMap::from([
            ("fsevents".to_string(), slots(&["2.3.2", "2.3.5"])),
            ("m".to_string(), slots(&["3", "11"])),
        ])
    );
}

#[tokio::test]
async fn a_range_nothing_satisfies_refuses_naming_unusable_matches() {
    let registry = FixtureRegistry::new().publish("a", "1.0.0", rel()).publish(
        "a",
        "3.0.0",
        rel().unusable(Unusable::NoIntegrity),
    );
    let refused = refuse(&registry, &input(vec![prod("a", "^3.0.0")])).await;
    let [
        ResolveRefusal::RangeUnsatisfiable {
            newest, unusable, ..
        },
    ] = &refused.refusals[..]
    else {
        panic!("{refused:?}");
    };
    // The newest usable version, never the unusable one listed beside it.
    assert_eq!(*newest, Some(tv("1.0.0")));
    assert_eq!(unusable[0].version, tv("3.0.0"));
    assert_eq!(unusable[0].reason, Unusable::NoIntegrity);
}

#[tokio::test]
async fn with_no_usable_version_there_is_no_newest() {
    let registry = FixtureRegistry::new().publish(
        "a",
        "3.0.0",
        rel().unusable(Unusable::ArtifactRefused {
            detail: "it is refused".into(),
        }),
    );
    let refused = refuse(&registry, &input(vec![prod("a", "^3.0.0")])).await;
    let [
        ResolveRefusal::RangeUnsatisfiable {
            newest, unusable, ..
        },
    ] = &refused.refusals[..]
    else {
        panic!("{refused:?}");
    };
    assert_eq!(*newest, None);
    assert_eq!(
        unusable[0].reason,
        Unusable::ArtifactRefused {
            detail: "it is refused".into()
        }
    );
}

#[tokio::test]
async fn specs_that_name_no_registry_range_refuse_each_with_its_kind() {
    let registry = FixtureRegistry::new().publish(
        "a",
        "1.0.0",
        rel()
            .dep_spec(
                DepClass::Prod,
                "x",
                Spec::NotRegistry {
                    spec: "git+https://h/x.git".into(),
                },
            )
            .dep_spec(DepClass::Peer, "y", Spec::Tag { tag: "next".into() })
            .dep_spec(DepClass::Prod, "z", toy_invalid("1.2", Strictness::Shared))
            .bad_name(DepClass::Prod, "Bad Name"),
    );
    let refused = refuse(&registry, &input(vec![prod("a", "^1.0.0")])).await;
    let mut found = kinds(&refused);
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "name_invalid",
            "non_registry_spec",
            "range_invalid",
            "tag_spec"
        ]
    );
}

#[tokio::test]
async fn the_root_s_own_dependencies_refuse_every_spec_but_a_range() {
    let registry = FixtureRegistry::new().publish("a", "1.0.0", rel());
    let refused = refuse(
        &registry,
        &input(vec![
            prod("a", "^1.0.0"),
            toy_bad_name(DepClass::Dev, "Bad Name"),
            toy_bad_name(DepClass::Optional, "Also Bad"),
            toy_dep_spec(
                DepClass::Optional,
                "x",
                Spec::NotRegistry {
                    spec: "file:../x".into(),
                },
            ),
            toy_dep_spec(
                DepClass::Optional,
                "y",
                toy_invalid("1.2", Strictness::Shared),
            ),
            toy_dep_spec(DepClass::Optional, "t", Spec::Tag { tag: "next".into() }),
            toy_dep_spec(
                DepClass::OptionalPeer,
                "z",
                Spec::NotRegistry {
                    spec: "npm:z@1".into(),
                },
            ),
        ]),
    )
    .await;
    assert_eq!(
        kinds(&refused),
        [
            "name_invalid",
            "name_invalid",
            "non_registry_spec",
            "range_invalid",
            "tag_spec",
            "non_registry_spec"
        ]
    );
    assert!(refused.notes.is_empty());
}

#[tokio::test]
async fn a_root_optional_dependency_no_version_satisfies_is_dropped() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("o", "1.0.0", rel());
    let resolution = resolved(
        &registry,
        &input(vec![
            prod("a", "^1.0.0"),
            toy_dep(DepClass::Optional, "o", "^9.0.0"),
        ]),
    )
    .await;
    assert_eq!(picked(&resolution), ["a@1.0.0"]);
    assert!(matches!(
        target(&resolution.root, DepClass::Optional, "o"),
        EdgeTarget::Absent(Absence::Dropped(DropReason::NoVersion { .. }))
    ));
}

// --- peers -----------------------------------------------------------------

#[tokio::test]
async fn a_required_peer_the_selection_misses_is_a_peer_conflict() {
    let registry = FixtureRegistry::new()
        .publish("r", "1.0.0", rel())
        .publish("r", "2.0.0", rel())
        .publish("plug", "1.0.0", rel().dep(DepClass::Peer, "r", "^2.0.0"));
    let refused = refuse(
        &registry,
        &input(vec![prod("r", "^1.0.0"), prod("plug", "^1.0.0")]),
    )
    .await;
    let [
        ResolveRefusal::PeerConflict {
            selected,
            peer,
            others,
            ..
        },
    ] = &refused.refusals[..]
    else {
        panic!("{refused:?}");
    };
    assert_eq!(*selected, tv("1.0.0"));
    assert_eq!(peer.range.to_string(), "^2.0.0");
    assert_eq!(others.len(), 1);
    assert!(
        refused.allowance.is_empty(),
        "a peer conflict pastes no entry"
    );
}

#[tokio::test]
async fn a_required_peer_is_a_requirement_like_any_other() {
    let registry = FixtureRegistry::new()
        .publish("r", "1.0.0", rel())
        .publish("r", "1.5.0", rel())
        .publish("plug", "1.0.0", rel().dep(DepClass::Peer, "r", "1.0.0"));
    let resolution = resolved(
        &registry,
        &input(vec![prod("r", "^1.0.0"), prod("plug", "^1.0.0")]),
    )
    .await;
    assert_eq!(picked(&resolution), ["plug@1.0.0", "r@1.0.0"]);
}

/// s in lines 1 and 2 (allowed), required by a (^1) and b (^2), plus a
/// requirer c of s with `class` and `range`.
fn two_slots(class: DepClass, range: &str) -> (FixtureRegistry, Input) {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel())
        .publish("s", "2.0.0", rel())
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "s", "^1.0.0"))
        .publish("b", "1.0.0", rel().dep(DepClass::Prod, "s", "^2.0.0"))
        .publish("c", "1.0.0", rel().dep(class, "s", range));
    let input = with_policy(
        input(vec![
            prod("a", "^1.0.0"),
            prod("b", "^1.0.0"),
            prod("c", "^1.0.0"),
        ]),
        &[("s", &["1", "2"])],
        0,
        &[],
    );
    (registry, input)
}

#[tokio::test]
async fn peers_to_a_name_with_two_slots() {
    // A required peer needs a context: refused, even where one slot fits.
    let (registry, input) = two_slots(DepClass::Peer, "^1.0.0");
    let refused = refuse(&registry, &input).await;
    assert_eq!(kinds(&refused), ["peer_needs_context"]);

    // An optional peer binds to the one slot that satisfies it.
    let (registry, input) = two_slots(DepClass::OptionalPeer, "^2.0.0");
    let resolution = resolved(&registry, &input).await;
    assert!(matches!(
        target(instance_edges(&resolution, "c@1.0.0"), DepClass::OptionalPeer, "s"),
        EdgeTarget::Instance(i) if i.version == tv("2.0.0")
    ));

    // None satisfies: absent, naming both instances.
    let (registry, input) = two_slots(DepClass::OptionalPeer, "^3.0.0");
    let resolution = resolved(&registry, &input).await;
    assert!(matches!(
        target(instance_edges(&resolution, "c@1.0.0"), DepClass::OptionalPeer, "s"),
        EdgeTarget::Absent(Absence::Unsatisfied { selected }) if selected.len() == 2
    ));

    // Several satisfy: refused.
    let (registry, input) = two_slots(DepClass::OptionalPeer, ">=1.0.0");
    let refused = refuse(&registry, &input).await;
    assert_eq!(kinds(&refused), ["peer_needs_context"]);
}

#[tokio::test]
async fn an_absent_optional_peer_is_never_resolved_whatever_its_spec() {
    let registry = FixtureRegistry::new().publish(
        "a",
        "1.0.0",
        rel()
            .dep_spec(
                DepClass::OptionalPeer,
                "native",
                Spec::NotRegistry {
                    spec: "npm:typescript@6".into(),
                },
            )
            .dep(DepClass::OptionalPeer, "unpublished", "^1.0.0")
            .bad_name(DepClass::OptionalPeer, "Bad Name"),
    );
    let resolution = resolved(&registry, &input(vec![prod("a", "^1.0.0")])).await;
    assert_eq!(picked(&resolution), ["a@1.0.0"]);
    let edges = instance_edges(&resolution, "a@1.0.0");
    for name in ["native", "unpublished"] {
        assert!(matches!(
            target(edges, DepClass::OptionalPeer, name),
            EdgeTarget::Absent(Absence::NotRequired)
        ));
        assert_eq!(registry.calls(name).total(), 0);
    }
}

#[tokio::test]
async fn a_present_optional_peer_with_a_bad_spec_refuses() {
    let registry = FixtureRegistry::new()
        .publish("native", "1.0.0", rel())
        .publish(
            "a",
            "1.0.0",
            rel().dep_spec(
                DepClass::OptionalPeer,
                "native",
                Spec::NotRegistry {
                    spec: "npm:typescript@6".into(),
                },
            ),
        );
    let refused = refuse(
        &registry,
        &input(vec![prod("a", "^1.0.0"), prod("native", "^1.0.0")]),
    )
    .await;
    assert_eq!(kinds(&refused), ["non_registry_spec"]);
}

/// vite's optional peer `yaml ^2` beside postcss-load-config's `yaml ^1`.
fn yaml(plc_range: &str) -> FixtureRegistry {
    FixtureRegistry::new()
        .publish("yaml", "1.10.3", rel())
        .publish("yaml", "2.4.0", rel())
        .publish("yaml", "3.0.0", rel())
        .publish(
            "vite",
            "1.0.0",
            rel().dep(DepClass::OptionalPeer, "yaml", "^2.0.0"),
        )
        .publish("plc", "1.0.0", rel().dep(DepClass::Prod, "yaml", plc_range))
}

#[tokio::test]
async fn optional_peer_ranges_are_soft() {
    let root = vec![prod("vite", "^1.0.0"), prod("plc", "^1.0.0")];

    // No version satisfies both: the optional peer is dropped for the
    // selection and left absent, naming the instance that is there.
    let registry = yaml("^1.10.0");
    let resolution = resolved(&registry, &input(root.clone())).await;
    assert_eq!(
        picked(&resolution),
        ["plc@1.0.0", "vite@1.0.0", "yaml@1.10.3"]
    );
    assert!(matches!(
        target(instance_edges(&resolution, "vite@1.0.0"), DepClass::OptionalPeer, "yaml"),
        EdgeTarget::Absent(Absence::Unsatisfied { selected })
            if selected.len() == 1 && selected[0].version == tv("1.10.3")
    ));

    // Some version satisfies both: selected with the optional peer's range
    // (2.4.0, not the newest 3.0.0).
    let registry = yaml(">=1.0.0");
    let resolution = resolved(&registry, &input(root)).await;
    assert_eq!(
        picked(&resolution),
        ["plc@1.0.0", "vite@1.0.0", "yaml@2.4.0"]
    );
    assert!(matches!(
        target(instance_edges(&resolution, "vite@1.0.0"), DepClass::OptionalPeer, "yaml"),
        EdgeTarget::Instance(i) if i.version == tv("2.4.0")
    ));
}

// --- optional dependencies -------------------------------------------------

#[tokio::test]
async fn optional_dependencies_npm_would_drop_are_dropped_with_a_note() {
    let registry = FixtureRegistry::new().publish("z", "1.0.0", rel()).publish(
        "a",
        "1.0.0",
        rel()
            .dep_spec(
                DepClass::Optional,
                "x",
                Spec::NotRegistry {
                    spec: "file:../x".into(),
                },
            )
            .dep_spec(
                DepClass::Optional,
                "y",
                toy_invalid("1.2", Strictness::Shared),
            )
            .dep(DepClass::Optional, "z", "^9.0.0")
            .bad_name(DepClass::Optional, "Bad Name"),
    );
    let resolution = resolved(&registry, &input(vec![prod("a", "^1.0.0")])).await;
    assert_eq!(picked(&resolution), ["a@1.0.0"]);
    let edges = instance_edges(&resolution, "a@1.0.0");
    for name in ["x", "y", "z"] {
        assert!(
            matches!(
                target(edges, DepClass::Optional, name),
                EdgeTarget::Absent(Absence::Dropped(_))
            ),
            "{name}"
        );
    }
    let dropped = resolution
        .notes
        .iter()
        .filter(|n| matches!(n, ResolveNote::OptionalDropped { .. }))
        .count();
    assert_eq!(dropped, 4);
}

#[tokio::test]
async fn optional_dependencies_refuse_where_npm_would_install_or_conflict() {
    let cases: [(ToyRelease, u32, &str); 4] = [
        // A conflict with another requirer.
        (
            rel().dep(DepClass::Optional, "w", "^2.0.0"),
            0,
            "line_conflict",
        ),
        // Only the cooldown keeps it out.
        (rel().dep(DepClass::Optional, "c", "^1.0.0"), 1, "cooldown"),
        // A range only the stricter grammar refuses: npm installs it.
        (
            rel().dep_spec(
                DepClass::Optional,
                "s",
                toy_invalid("=1.0.0", Strictness::Stricter),
            ),
            0,
            "range_invalid",
        ),
        // A tag.
        (
            rel().dep_spec(DepClass::Optional, "t", Spec::Tag { tag: "next".into() }),
            0,
            "tag_spec",
        ),
    ];
    for (release, days, kind) in cases {
        let registry = FixtureRegistry::new()
            .publish("w", "1.0.0", rel())
            .publish("w", "2.0.0", rel())
            .publish("c", "1.0.0", rel().published(Some(young())))
            .publish("a", "1.0.0", release);
        let input = with_policy(
            input(vec![prod("a", "^1.0.0"), prod("w", "^1.0.0")]),
            &[],
            days,
            &[],
        );
        let refused = refuse(&registry, &input).await;
        assert_eq!(kinds(&refused), [kind]);
    }
}

// --- determinism and the invariant check -----------------------------------

/// A graph that narrows, conflicts into allowed slots, binds and leaves
/// optional peers, and drops an optional dependency.
fn busy(jitter: Option<u64>) -> FixtureRegistry {
    let registry = two_lines()
        .publish("a", "1.0.0", rel())
        .publish(
            "a",
            "1.2.0",
            rel()
                .dep(DepClass::Prod, "b", "^1.0.0")
                .dep(DepClass::Prod, "c", "^1.0.0"),
        )
        .publish("b", "1.0.0", rel().dep(DepClass::Prod, "m", "^3.0.0"))
        .publish("b", "1.1.0", rel().dep(DepClass::Prod, "m", "^3.0.0"))
        .publish(
            "c",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "p", "^1.0.0")
                .dep(DepClass::Optional, "gone", "^4.0.0"),
        )
        .publish("gone", "1.0.0", rel())
        .publish("q", "1.0.0", rel().dep(DepClass::Prod, "r", "^1.0.0"))
        .publish("r", "1.0.0", rel().dep(DepClass::Prod, "b", "1.0.0"))
        .publish(
            "vite",
            "1.0.0",
            rel().dep(DepClass::OptionalPeer, "yaml", "^2.0.0"),
        )
        .publish("plc", "1.0.0", rel().dep(DepClass::Prod, "yaml", "^1.0.0"))
        .publish("yaml", "1.10.3", rel())
        .publish("yaml", "2.4.0", rel());
    match jitter {
        Some(seed) => registry.jitter(seed),
        None => registry,
    }
}

fn busy_input() -> Input {
    with_policy(
        input(vec![
            prod("a", "^1.0.0"),
            prod("q", "^1.0.0"),
            prod("vite", "^1.0.0"),
            prod("plc", "^1.0.0"),
        ]),
        &[("m", &["3", "11"])],
        0,
        &[],
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_output_is_independent_of_fetch_timing() {
    let input = busy_input();
    let resolution = resolved(&busy(None), &input).await;
    assert_eq!(
        picked(&resolution),
        [
            "a@1.2.0",
            "b@1.0.0",
            "c@1.0.0",
            "m@3.1.0",
            "m@11.2.0",
            "p@1.0.0",
            "plc@1.0.0",
            "q@1.0.0",
            "r@1.0.0",
            "vite@1.0.0",
            "yaml@1.10.3"
        ]
    );
    let expected = format!("{resolution:?}");
    for seed in 1..=12 {
        let registry = busy(Some(seed));
        let resolution = resolve(&registry, &input, 8).await.unwrap();
        assert_eq!(format!("{resolution:?}"), expected, "seed {seed}");
    }
}

#[tokio::test]
async fn the_invariant_check_catches_a_planted_violation() {
    let input = busy_input();
    let resolution = resolved(&busy(None), &input).await;
    check_invariants(&input, &resolution).unwrap();

    // A root edge pointed at a version outside its range and the graph.
    let mut planted = resolution.clone();
    let edge = planted
        .root
        .get_mut(&DepClass::Prod)
        .unwrap()
        .get_mut("a")
        .unwrap();
    edge.target = EdgeTarget::Instance(InstanceId {
        name: "a".to_string(),
        version: tv("9.0.0"),
    });
    let violations = check_invariants(&input, &planted).unwrap_err();
    assert!(
        violations
            .iter()
            .any(|v| matches!(v, InvariantViolation::MissingInstance { .. }))
    );
    assert!(
        violations
            .iter()
            .any(|v| matches!(v, InvariantViolation::Unsatisfied { .. }))
    );
    // What only `a` reached is now unreached.
    assert!(
        violations
            .iter()
            .any(|v| matches!(v, InvariantViolation::Unreachable { .. }))
    );

    // A second instance of a name with no allowance.
    let mut planted = resolution.clone();
    let (id, node) = planted
        .instances
        .iter()
        .find(|(id, _)| id.name == "yaml")
        .map(|(id, node)| (id.clone(), node.clone()))
        .unwrap();
    planted.instances.insert(
        InstanceId {
            version: tv("2.4.0"),
            ..id
        },
        node,
    );
    let violations = check_invariants(&input, &planted).unwrap_err();
    assert!(
        violations
            .iter()
            .any(|v| matches!(v, InvariantViolation::SeveralInstances { .. }))
    );

    // A non-optional dependency without an instance edge.
    let mut planted = resolution;
    planted.root.get_mut(&DepClass::Prod).unwrap().remove("q");
    let violations = check_invariants(&input, &planted).unwrap_err();
    assert!(violations.iter().any(|v| matches!(
        v,
        InvariantViolation::MissingEdge { requirer: Requirer::Root, name, .. } if name == "q"
    )));
}

#[test]
fn toy_ranges_parse_as_documented() {
    let r = tr("^1.2.0 || ~0.3.1");
    for (v, ok) in [
        ("1.2.0", true),
        ("1.9.9", true),
        ("2.0.0", false),
        ("0.3.5", true),
        ("0.4.0", false),
    ] {
        assert_eq!(ToyScheme::satisfies(&r, &tv(v)), ok, "{v}");
    }
    assert!(ToyScheme::satisfies(&tr("*"), &tv("7.0.0")));
}

// --- from review round 1 ---------------------------------------------------

fn with_allow(input: Input, allow: &[(&str, &[&str])], days: u32) -> Input {
    with_policy(input, allow, days, &[])
}

fn policy_from(
    allow: &BTreeMap<String, Vec<String>>,
    days: u32,
) -> Result<Policy<ToyScheme, String, ToyPattern>, Vec<PolicyInvalid<ToyScheme, String>>> {
    Policy::new(
        allow.iter().map(|(n, s)| (n.clone(), s.clone())).collect(),
        Cooldown {
            days,
            exempt: Vec::new(),
        },
    )
}

/// The refused run's allowance block merged over `input`'s allowances, as
/// a user would paste it.
fn paste(input: &Input, refused: &ToyRefused) -> Input {
    let mut allow: BTreeMap<String, Vec<String>> = input
        .policy
        .allowances()
        .iter()
        .map(|(n, s)| (n.clone(), s.iter().map(ToString::to_string).collect()))
        .collect();
    for (name, slots) in &refused.allowance {
        allow.insert(
            name.clone(),
            slots.iter().map(ToString::to_string).collect(),
        );
    }
    let mut pasted = input.clone();
    pasted.policy = match policy_from(&allow, input.policy.cooldown().days) {
        Ok(p) => p,
        Err(invalid) => panic!("the pasted block is policy_invalid: {invalid:?} from {allow:?}"),
    };
    pasted
}

/// Refuse, paste the block, re-resolve: the pasted run must not refuse.
async fn refuse_then_paste(registry: &FixtureRegistry, input: &Input) -> (ToyRefused, Output) {
    let refused = refuse(registry, input).await;
    let pasted = paste(input, &refused);
    match run(registry, &pasted).await {
        Ok(resolution) => (refused, resolution),
        Err(e) => panic!("the pasted block still refuses: {e:?}"),
    }
}

fn block(refused: &ToyRefused) -> BTreeMap<String, Vec<String>> {
    refused
        .allowance
        .iter()
        .map(|(n, s)| (n.clone(), s.iter().map(ToString::to_string).collect()))
        .collect()
}

fn unused_notes(resolution: &Output) -> Vec<String> {
    resolution
        .notes
        .iter()
        .filter_map(|n| match n {
            ResolveNote::UnusedAllowance { name, .. } => Some(name.clone()),
            ResolveNote::UnusedSlot { name, slot } => Some(format!("{name} {slot}")),
            _ => None,
        })
        .collect()
}

fn m_lines() -> FixtureRegistry {
    FixtureRegistry::new()
        .publish("m", "2.3.2", rel())
        .publish("m", "2.3.3", rel())
        .publish("m", "2.3.4", rel())
        .publish("m", "3.0.0", rel())
        .publish("m", "3.1.0", rel())
        .publish("m", "10.0.0", rel())
        .publish("m", "11.0.0", rel())
        .publish("m", "11.2.0", rel())
}

/// One requirer per range: `r0`, `r1`, … each requiring `m` with its range.
fn requirers(registry: FixtureRegistry, ranges: &[&str]) -> (FixtureRegistry, Input) {
    let mut registry = registry;
    let mut root = Vec::new();
    for (i, range) in ranges.iter().enumerate() {
        let name = format!("r{i}");
        registry = registry.publish(&name, "1.0.0", rel().dep(DepClass::Prod, "m", range));
        root.push(prod(&name, "^1.0.0"));
    }
    (registry, input(root))
}

fn id(name: &str, version: &str) -> InstanceId<ToyScheme, String> {
    InstanceId {
        name: name.to_string(),
        version: tv(version),
    }
}

#[tokio::test]
async fn a_pasted_line_conflict_entry_resolves() {
    let (registry, input) = requirers(m_lines(), &["^3.0.0", "^11.0.0"]);
    let (refused, resolution) = refuse_then_paste(&registry, &input).await;
    assert_eq!(kinds(&refused), ["line_conflict"]);
    assert_eq!(picked(&resolution).len(), 4);
}

#[tokio::test]
async fn a_pasted_range_conflict_entry_resolves() {
    let (registry, input) = requirers(m_lines(), &["2.3.2", "~2.3.3"]);
    let (refused, _) = refuse_then_paste(&registry, &input).await;
    assert_eq!(kinds(&refused), ["range_conflict"]);
    assert_eq!(block(&refused)["m"], ["2.3.2", "2.3.4"]);
}

#[tokio::test]
async fn a_conflict_inside_an_allowed_line_pins_only_that_line() {
    let (registry, input) = requirers(m_lines(), &["3.0.0", "^3.1.0", "^11.0.0"]);
    let input = with_allow(input, &[("m", &["3", "11"])], 0);
    let (refused, resolution) = refuse_then_paste(&registry, &input).await;
    assert_eq!(kinds(&refused), ["range_conflict"]);
    assert_eq!(block(&refused)["m"], ["3.0.0", "3.1.0", "11"]);
    assert_eq!(picked(&resolution).len(), 6);
}

#[tokio::test]
async fn a_conflict_on_a_new_line_beside_an_allowance_is_a_line_conflict() {
    let (registry, input) = requirers(m_lines(), &["2.3.2", "2.3.3", "^3.0.0", "^11.0.0"]);
    let input = with_allow(input, &[("m", &["3", "11"])], 0);
    let (refused, _) = refuse_then_paste(&registry, &input).await;
    assert_eq!(kinds(&refused), ["line_conflict"]);
    assert_eq!(block(&refused)["m"], ["2.3.2", "2.3.3", "3", "11"]);
}

#[tokio::test]
async fn a_widened_entry_drops_slots_no_requirement_uses() {
    // The policy pinned 2.3.2 and 2.3.3; the 2.3.2 requirer moved to 2.3.4.
    let (registry, input) = requirers(m_lines(), &["2.3.4", "2.3.3"]);
    let input = with_allow(input, &[("m", &["2.3.2", "2.3.3"])], 0);
    let (refused, resolution) = refuse_then_paste(&registry, &input).await;
    assert_eq!(kinds(&refused), ["range_conflict"]);
    assert_eq!(block(&refused)["m"], ["2.3.3", "2.3.4"]);
    assert!(unused_notes(&resolution).is_empty());

    // A line: [3, 10] with requirers ^3 and ^11 prints [3, 11].
    let (registry, input) = requirers(m_lines(), &["^3.0.0", "^11.0.0"]);
    let input = with_allow(input, &[("m", &["3", "10"])], 0);
    let (refused, resolution) = refuse_then_paste(&registry, &input).await;
    assert_eq!(kinds(&refused), ["line_conflict"]);
    assert_eq!(block(&refused)["m"], ["3", "11"]);
    assert!(unused_notes(&resolution).is_empty());
}

#[tokio::test]
async fn an_unused_slot_in_an_allowance_in_use_is_a_note() {
    let (registry, input) = requirers(m_lines(), &["2.3.4", "2.3.3"]);
    let input = with_allow(input, &[("m", &["2.3.2", "2.3.3", "2.3.4"])], 0);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(unused_notes(&resolution), ["m 2.3.2"]);
}

#[tokio::test]
async fn one_run_s_block_pastes_into_a_policy_that_resolves() {
    let registry = m_lines()
        .publish("n", "1.0.0", rel())
        .publish("n", "2.0.0", rel())
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "m", "^11.0.0"))
        .publish(
            "b",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "n", "^2.0.0")
                .dep(DepClass::Prod, "m", "2.3.2"),
        )
        .publish("c", "1.0.0", rel().dep(DepClass::Prod, "m", "~2.3.3"));
    let input = input(vec![
        prod("m", "^3.0.0"),
        prod("n", "^1.0.0"),
        prod("a", "^1.0.0"),
        prod("b", "^1.0.0"),
        prod("c", "^1.0.0"),
    ]);
    let (refused, _) = refuse_then_paste(&registry, &input).await;
    assert_eq!(refused.allowance.len(), 2);
}

/// A line conflict on x caused only by a@1.1.0, which a later pin retracts:
/// neither the refusal nor x's entry survives, and x ends with one instance.
#[tokio::test]
async fn a_conflict_from_a_retracted_edge_is_not_reported() {
    let registry = FixtureRegistry::new()
        .publish("x", "1.0.0", rel())
        .publish("x", "2.0.0", rel())
        .publish("a", "1.0.0", rel())
        .publish("a", "1.1.0", rel().dep(DepClass::Prod, "x", "^2.0.0"))
        .publish("q", "1.0.0", rel().dep(DepClass::Prod, "p", "^1.0.0"))
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "a", "1.0.0"));
    let resolution = resolved(
        &registry,
        &input(vec![
            prod("x", "^1.0.0"),
            prod("a", "^1.0.0"),
            prod("q", "^1.0.0"),
        ]),
    )
    .await;
    assert_eq!(
        picked(&resolution),
        ["a@1.0.0", "p@1.0.0", "q@1.0.0", "x@1.0.0"]
    );
}

#[tokio::test]
async fn a_cooldown_refusal_on_a_transient_name_is_not_reported() {
    let registry = FixtureRegistry::new()
        .publish("y", "1.0.0", rel().published(Some(young())))
        .publish("a", "1.0.0", rel())
        .publish("a", "1.1.0", rel().dep(DepClass::Prod, "y", "^1.0.0"))
        .publish("q", "1.0.0", rel().dep(DepClass::Prod, "p", "^1.0.0"))
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "a", "1.0.0"));
    let input = with_allow(
        input(vec![prod("a", "^1.0.0"), prod("q", "^1.0.0")]),
        &[],
        1,
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["a@1.0.0", "p@1.0.0", "q@1.0.0"]);
    assert_eq!(registry.calls("y").release_age, 1);
}

#[tokio::test]
async fn a_chain_deeper_than_the_round_cap_refuses_as_unsettled() {
    let chain = |depth: usize| {
        let mut registry = FixtureRegistry::new();
        for i in 0..depth {
            let release = if i + 1 < depth {
                rel().dep(DepClass::Prod, &format!("n{:03}", i + 1), "^1.0.0")
            } else {
                rel()
            };
            registry = registry.publish(&format!("n{i:03}"), "1.0.0", release);
        }
        registry
    };
    let input = input(vec![prod("n000", "^1.0.0")]);
    assert!(run(&chain(MAX_RESOLVE_ROUNDS - 8), &input).await.is_ok());
    let refused = refuse(&chain(MAX_RESOLVE_ROUNDS + 12), &input).await;
    assert_eq!(kinds(&refused), ["resolution_unsettled"]);
}

#[tokio::test]
async fn a_soft_range_never_makes_the_cooldown_refuse() {
    // The version satisfying both is young; an older one in the same tier
    // satisfies the hard range alone.
    let registry = FixtureRegistry::new()
        .publish("y", "1.0.0", rel())
        .publish("y", "1.1.0", rel().published(Some(young())))
        .publish(
            "v",
            "1.0.0",
            rel().dep(DepClass::OptionalPeer, "y", "^1.1.0"),
        );
    let input = with_allow(
        input(vec![prod("y", "^1.0.0"), prod("v", "^1.0.0")]),
        &[],
        1,
    );
    // The settled graph leaves the optional peer unsatisfied, with the
    // cooldown's note; it is refused only for its placement (package.json's
    // y sits at the top of node_modules, where v reaches it), never for
    // the cooldown.
    let resolution = resolve_unplaced(&registry, &input, 4).await.unwrap();
    check_invariants(&input, &resolution).unwrap();
    assert_eq!(picked(&resolution), ["v@1.0.0", "y@1.0.0"]);
    assert!(matches!(
        target(
            instance_edges(&resolution, "v@1.0.0"),
            DepClass::OptionalPeer,
            "y"
        ),
        EdgeTarget::Absent(Absence::Unsatisfied { .. })
    ));
    assert!(
        resolution
            .notes
            .iter()
            .any(|n| matches!(n, ResolveNote::CooldownHeldBack { .. }))
    );
    let refused = refuse(&registry, &input).await;
    assert_eq!(kinds(&refused), ["optional_peer_exposed"]);
    assert!(refused.allowance.is_empty());
}

#[tokio::test]
async fn the_cooldown_moves_the_pick_inside_a_slot() {
    let registry = FixtureRegistry::new()
        .publish("m", "3.0.0", rel())
        .publish("m", "11.0.0", rel())
        .publish("m", "11.2.0", rel().published(Some(young())));
    let (registry, input) = requirers(registry, &["^3.0.0", "^11.0.0"]);
    let input = with_allow(input, &[("m", &["3", "11"])], 1);
    let resolution = resolved(&registry, &input).await;
    assert!(picked(&resolution).contains(&"m@11.0.0".to_string()));
    assert!(
        resolution
            .notes
            .iter()
            .any(|n| matches!(n, ResolveNote::CooldownHeldBack { .. }))
    );
}

#[tokio::test]
async fn an_unusable_or_unpublished_promoted_version_still_ranks_the_tiers() {
    let registry = FixtureRegistry::new()
        .publish("t", "1.0.0", rel())
        .publish("t", "1.1.0", rel().unusable(Unusable::NoIntegrity))
        .publish("t", "1.2.0", rel())
        .promote("t", "1.1.0");
    let resolution = resolved(&registry, &input(vec![prod("t", "^1.0.0")])).await;
    assert_eq!(picked(&resolution), ["t@1.0.0"]);
    let registry = FixtureRegistry::new()
        .publish("t", "1.0.0", rel())
        .publish("t", "1.2.0", rel())
        .promote("t", "1.1.0");
    let resolution = resolved(&registry, &input(vec![prod("t", "^1.0.0")])).await;
    assert_eq!(picked(&resolution), ["t@1.0.0"]);
}

#[tokio::test]
async fn a_required_peer_another_allowed_slot_would_satisfy_needs_a_context() {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel())
        .publish("s", "2.0.0", rel())
        .publish("plug", "1.0.0", rel().dep(DepClass::Peer, "s", "^2.0.0"));
    let root = vec![prod("s", "^1.0.0"), prod("plug", "^1.0.0")];
    let refused = refuse(
        &registry,
        &with_allow(input(root.clone()), &[("s", &["1", "2"])], 0),
    )
    .await;
    assert_eq!(kinds(&refused), ["peer_needs_context"]);
    // No allowance: the same graph is a plain peer conflict.
    let refused = refuse(&registry, &input(root)).await;
    assert_eq!(kinds(&refused), ["peer_conflict"]);
}

#[tokio::test]
async fn peers_alone_in_conflict_refuse_as_one_peer_conflict() {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel())
        .publish("s", "2.0.0", rel())
        .publish("p1", "1.0.0", rel().dep(DepClass::Peer, "s", "^1.0.0"))
        .publish("p2", "1.0.0", rel().dep(DepClass::Peer, "s", "^2.0.0"));
    let refused = refuse(
        &registry,
        &input(vec![prod("p1", "^1.0.0"), prod("p2", "^1.0.0")]),
    )
    .await;
    assert_eq!(kinds(&refused), ["peer_conflict"]);
}

#[tokio::test]
async fn an_optional_peer_binds_to_its_slot_through_the_lock() {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel())
        .publish("s", "2.0.0", rel())
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "s", "^1.0.0"))
        .publish("b", "1.0.0", rel().dep(DepClass::Prod, "s", "^2.0.0"))
        .publish(
            "c",
            "1.0.0",
            rel().dep(DepClass::OptionalPeer, "s", "^2.0.0"),
        );
    let mut input = with_allow(
        input(vec![
            prod("a", "^1.0.0"),
            prod("b", "^1.0.0"),
            prod("c", "^1.0.0"),
        ]),
        &[("s", &["1", "2"])],
        0,
    );
    input.preference = locked(
        &registry,
        &[
            ("a", "1.0.0"),
            ("b", "1.0.0"),
            ("c", "1.0.0"),
            ("s", "1.0.0"),
            ("s", "2.0.0"),
        ],
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(registry.total_calls().total(), 0);
    assert!(matches!(
        target(instance_edges(&resolution, "c@1.0.0"), DepClass::OptionalPeer, "s"),
        EdgeTarget::Instance(i) if i.version == tv("2.0.0")
    ));
}

#[tokio::test]
async fn a_moved_range_reselects_only_that_name() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "c", "^1.0.0"))
        .publish("a", "1.1.0", rel())
        .publish("b", "1.0.0", rel())
        .publish("b", "1.4.0", rel())
        .publish("c", "1.0.0", rel())
        .publish("c", "1.1.0", rel());
    let mut input = input(vec![prod("a", "^1.0.0"), prod("b", "^1.2.0")]);
    input.preference = locked(&registry, &[("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.0.0")]);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["a@1.0.0", "b@1.4.0", "c@1.0.0"]);
    assert_eq!(registry.calls("a").total(), 0);
    assert_eq!(registry.calls("c").total(), 0);
    assert_eq!(registry.calls("b").versions, 1);
}

#[tokio::test]
async fn a_swept_cycle_no_longer_constrains_a_reached_name() {
    let registry = FixtureRegistry::new()
        .publish("x", "1.0.0", rel())
        .publish("x", "1.1.0", rel().dep(DepClass::Prod, "c", "^1.0.0"))
        .publish(
            "c",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "d", "^1.0.0")
                .dep(DepClass::Prod, "z", "^2.0.0"),
        )
        .publish("d", "1.0.0", rel().dep(DepClass::Prod, "c", "^1.0.0"))
        .publish("z", "1.0.0", rel())
        .publish("z", "2.0.0", rel())
        .publish("q", "1.0.0", rel().dep(DepClass::Prod, "p", "^1.0.0"))
        .publish("p", "1.0.0", rel().dep(DepClass::Prod, "x", "1.0.0"));
    let resolution = resolved(
        &registry,
        &input(vec![
            prod("x", "^1.0.0"),
            prod("q", "^1.0.0"),
            prod("z", "^1.0.0"),
        ]),
    )
    .await;
    assert_eq!(
        picked(&resolution),
        ["p@1.0.0", "q@1.0.0", "x@1.0.0", "z@1.0.0"]
    );
}

/// With yaml@1 and yaml@2 both locked and a hard `>=1`, the optional peer's
/// `^1` keeps 1.10.3, not the higher 2.4.0.
#[tokio::test]
async fn prefer_locked_takes_the_locked_version_an_optional_peer_accepts() {
    let registry = FixtureRegistry::new()
        .publish("yaml", "1.10.3", rel())
        .publish("yaml", "2.4.0", rel())
        .publish(
            "v",
            "1.0.0",
            rel().dep(DepClass::OptionalPeer, "yaml", "^1.0.0"),
        );
    let mut input = input(vec![prod("yaml", ">=1.0.0"), prod("v", "^1.0.0")]);
    input.preference = locked(
        &registry,
        &[("yaml", "1.10.3"), ("yaml", "2.4.0"), ("v", "1.0.0")],
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["v@1.0.0", "yaml@1.10.3"]);
    assert_eq!(registry.total_calls().total(), 0);
}

fn permutable(reverse: bool, jitter: Option<u64>) -> FixtureRegistry {
    let deps = |list: &[(&str, &str)]| {
        let mut r = rel();
        let mut list = list.to_vec();
        if reverse {
            list.reverse();
        }
        for (n, range) in list {
            r = r.dep(DepClass::Prod, n, range);
        }
        r
    };
    let registry = m_lines()
        .publish("n", "1.0.0", rel())
        .publish("n", "1.5.0", rel())
        .publish("n", "2.0.0", rel())
        .publish(
            "a",
            "1.0.0",
            deps(&[("m", "^11.0.0"), ("n", "^1.0.0"), ("b", "^1.0.0")]),
        )
        .publish("a", "1.2.0", deps(&[("m", "^11.0.0"), ("n", "^2.0.0")]))
        .publish("b", "1.0.0", deps(&[("m", "2.3.2"), ("n", "1.0.0")]))
        .publish("c", "1.0.0", deps(&[("m", "~2.3.3"), ("a", "1.0.0")]))
        .publish(
            "v",
            "1.0.0",
            rel().dep(DepClass::OptionalPeer, "n", "^2.0.0"),
        );
    match jitter {
        Some(seed) => registry.jitter(seed),
        None => registry,
    }
}

fn permutable_input(reverse: bool) -> Input {
    let mut root = vec![
        prod("m", "^3.0.0"),
        prod("a", "^1.0.0"),
        prod("c", "^1.0.0"),
        prod("v", "^1.0.0"),
    ];
    if reverse {
        root.reverse();
    }
    input(root)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_are_independent_of_timing_and_input_order() {
    let base = format!(
        "{:?}",
        run(&permutable(false, None), &permutable_input(false))
            .await
            .unwrap_err()
    );
    for seed in 1..=8 {
        for reverse in [false, true] {
            let got = format!(
                "{:?}",
                resolve(
                    &permutable(reverse, Some(seed)),
                    &permutable_input(reverse),
                    8
                )
                .await
                .unwrap_err()
            );
            assert_eq!(got, base, "seed {seed} reverse {reverse}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resolutions_are_independent_of_timing_and_input_order() {
    let pasted = |reverse| {
        let mut input = permutable_input(reverse);
        let allow: BTreeMap<String, Vec<String>> = BTreeMap::from([(
            "m".to_string(),
            ["2.3.2", "2.3.4", "3", "11"]
                .iter()
                .map(ToString::to_string)
                .collect(),
        )]);
        input.policy = policy_from(&allow, 0).unwrap();
        // A preference in reversed order, for one name with two versions.
        let mut locked = vec![
            LockedVersion {
                version: tv("2.3.2"),
                manifest: LockedManifest::Unanchored,
            },
            LockedVersion {
                version: tv("11.0.0"),
                manifest: LockedManifest::Unanchored,
            },
        ];
        if reverse {
            locked.reverse();
        }
        input.preference.insert("m".to_string(), locked);
        input
    };
    let base = normalize(&resolved(&permutable(false, None), &pasted(false)).await);
    for seed in 1..=8 {
        for reverse in [false, true] {
            let got = normalize(
                &resolve(&permutable(reverse, Some(seed)), &pasted(reverse), 8)
                    .await
                    .unwrap(),
            );
            assert_eq!(got, base, "seed {seed} reverse {reverse}");
        }
    }
}

/// Everything but the manifests (which keep their declared dep order).
fn normalize(resolution: &Output) -> String {
    let instances: Vec<String> = resolution
        .instances
        .iter()
        .map(|(id, node)| format!("{id} {:?} {:?}", node.origin, node.edges))
        .collect();
    format!(
        "root {:?}\ninstances {instances:#?}\nnotes {:?}",
        resolution.root, resolution.notes
    )
}

/// s on two allowed lines; c's optional peers: s `^3` (unsatisfied) and
/// `nobody` (never required).
fn small() -> (FixtureRegistry, Input) {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel())
        .publish("s", "2.0.0", rel())
        .publish("a", "1.0.0", rel().dep(DepClass::Prod, "s", "^1.0.0"))
        .publish("b", "1.0.0", rel().dep(DepClass::Prod, "s", "^2.0.0"))
        .publish(
            "c",
            "1.0.0",
            rel().dep(DepClass::OptionalPeer, "s", "^3.0.0").dep(
                DepClass::OptionalPeer,
                "nobody",
                "^1.0.0",
            ),
        );
    let input = with_allow(
        input(vec![
            prod("a", "^1.0.0"),
            prod("b", "^1.0.0"),
            prod("c", "^1.0.0"),
        ]),
        &[("s", &["1", "2"])],
        0,
    );
    (registry, input)
}

#[tokio::test]
async fn the_invariant_check_catches_instances_outside_or_sharing_slots() {
    let (registry, input) = small();
    let resolution = resolved(&registry, &input).await;
    let violations = |r: &Output| check_invariants(&input, r).err().unwrap_or_default();

    // An instance of s on line 3.
    let mut planted = resolution.clone();
    let node = planted.instances[&id("s", "1.0.0")].clone();
    planted.instances.remove(&id("s", "1.0.0"));
    planted.instances.insert(id("s", "3.0.0"), node.clone());
    assert!(
        violations(&planted)
            .iter()
            .any(|v| matches!(v, InvariantViolation::OutsideSlots { .. }))
    );

    // Two instances on line 1.
    let mut planted = resolution;
    planted.instances.insert(id("s", "1.5.0"), node);
    assert!(
        violations(&planted)
            .iter()
            .any(|v| matches!(v, InvariantViolation::SharedSlot { .. }))
    );
}

#[tokio::test]
async fn the_invariant_check_holds_edges_to_their_declarations() {
    let (registry, input) = small();
    let resolution = resolved(&registry, &input).await;
    let violations = |r: &Output| check_invariants(&input, r).err().unwrap_or_default();

    // The declared range is tested, not the edge's copy of it.
    let mut planted = resolution.clone();
    {
        let edge = planted
            .instances
            .get_mut(&id("a", "1.0.0"))
            .unwrap()
            .edges
            .get_mut(&DepClass::Prod)
            .unwrap()
            .get_mut("s")
            .unwrap();
        edge.spec = Spec::Range(tr("*"));
        edge.target = EdgeTarget::Instance(id("s", "2.0.0"));
    }
    assert!(
        violations(&planted)
            .iter()
            .any(|v| matches!(v, InvariantViolation::Unsatisfied { .. }))
    );

    // The edge's copy of the spec rewritten.
    let mut planted = resolution.clone();
    planted
        .instances
        .get_mut(&id("c", "1.0.0"))
        .unwrap()
        .edges
        .get_mut(&DepClass::OptionalPeer)
        .unwrap()
        .get_mut("s")
        .unwrap()
        .spec = Spec::Range(tr("^2.0.0"));
    assert!(matches!(
        &violations(&planted)[..],
        [InvariantViolation::SpecMismatch { .. }]
    ));

    // Never required while the name has instances.
    let mut planted = resolution.clone();
    planted
        .instances
        .get_mut(&id("c", "1.0.0"))
        .unwrap()
        .edges
        .get_mut(&DepClass::OptionalPeer)
        .unwrap()
        .get_mut("s")
        .unwrap()
        .target = EdgeTarget::Absent(Absence::NotRequired);
    assert_eq!(
        violations(&planted),
        [InvariantViolation::WrongAbsence {
            requirer: Requirer::Instance(id("c", "1.0.0")),
            class: DepClass::OptionalPeer,
            name: "s".to_string(),
        }]
    );

    // Unsatisfied naming only some of the instances.
    let mut planted = resolution.clone();
    planted
        .instances
        .get_mut(&id("c", "1.0.0"))
        .unwrap()
        .edges
        .get_mut(&DepClass::OptionalPeer)
        .unwrap()
        .get_mut("s")
        .unwrap()
        .target = EdgeTarget::Absent(Absence::Unsatisfied {
        selected: vec![id("s", "1.0.0")],
    });
    assert!(matches!(
        &violations(&planted)[..],
        [InvariantViolation::WrongAbsence { .. }]
    ));

    // Unsatisfied while the declared range is satisfied by an instance.
    let mut planted = resolution.clone();
    {
        let c = planted.instances.get_mut(&id("c", "1.0.0")).unwrap();
        let mut manifest = (*c.manifest).clone();
        manifest.deps[0] = toy_dep(DepClass::OptionalPeer, "s", "^2.0.0");
        c.manifest = Arc::new(manifest);
        c.edges
            .get_mut(&DepClass::OptionalPeer)
            .unwrap()
            .get_mut("s")
            .unwrap()
            .spec = Spec::Range(tr("^2.0.0"));
    }
    assert!(matches!(
        &violations(&planted)[..],
        [InvariantViolation::WrongAbsence { .. }]
    ));

    // Dropped on a dependency that isn't optional.
    let mut planted = resolution.clone();
    planted
        .instances
        .get_mut(&id("a", "1.0.0"))
        .unwrap()
        .edges
        .get_mut(&DepClass::Prod)
        .unwrap()
        .get_mut("s")
        .unwrap()
        .target = EdgeTarget::Absent(Absence::Dropped(DropReason::NoVersion {
        range: tr("^1.0.0"),
    }));
    assert!(
        violations(&planted)
            .iter()
            .any(|v| matches!(v, InvariantViolation::MissingEdge { .. }))
    );

    // Declared optional peers with no edge, and an undeclared edge.
    let mut planted = resolution;
    {
        let c_edges = &mut planted.instances.get_mut(&id("c", "1.0.0")).unwrap().edges;
        c_edges.remove(&DepClass::OptionalPeer);
        c_edges.entry(DepClass::Prod).or_default().insert(
            "s".to_string(),
            ResolvedEdge {
                spec: Spec::Range(tr("^2.0.0")),
                target: EdgeTarget::Instance(id("s", "2.0.0")),
            },
        );
    }
    let found = violations(&planted);
    let missing = found
        .iter()
        .filter(|v| matches!(v, InvariantViolation::MissingEdge { .. }))
        .count();
    assert_eq!(missing, 2);
    assert!(
        found
            .iter()
            .any(|v| matches!(v, InvariantViolation::UndeclaredEdge { .. }))
    );
}

/// One version per package holds: a single instance outside an allowance
/// it didn't need is valid, and carries the unused-allowance note.
#[tokio::test]
async fn one_instance_outside_an_unused_allowance_is_valid() {
    let (registry, input) = requirers(m_lines().publish("m", "5.0.0", rel()), &["^5.0.0"]);
    let input = with_allow(input, &[("m", &["3", "11"])], 0);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["m@5.0.0", "r0@1.0.0"]);
    assert_eq!(unused_notes(&resolution), ["m"]);
}

// --- from review round 2 ---------------------------------------------------

/// The locked path leaves a required peer it can't bind to the fresh path,
/// so a lock holding both slots refuses with the fresh run's kind.
#[tokio::test]
async fn a_required_peer_refuses_with_the_same_kind_through_the_lock() {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel())
        .publish("s", "2.0.0", rel())
        .publish("plug", "1.0.0", rel().dep(DepClass::Peer, "s", "^2.0.0"));
    let root = vec![prod("s", "^1.0.0"), prod("plug", "^1.0.0")];
    let fresh = with_allow(input(root), &[("s", &["1", "2"])], 0);
    let mut through_the_lock = fresh.clone();
    through_the_lock.preference = locked(
        &registry,
        &[("s", "1.0.0"), ("s", "2.0.0"), ("plug", "1.0.0")],
    );
    assert_eq!(
        kinds(&refuse(&registry, &fresh).await),
        ["peer_needs_context"]
    );
    assert_eq!(
        kinds(&refuse(&registry, &through_the_lock).await),
        ["peer_needs_context"]
    );
}

/// A required peer only another version of the selected slot satisfies,
/// beside an allowance whose other slot doesn't: a plain peer conflict.
#[tokio::test]
async fn a_required_peer_only_the_selected_slot_could_satisfy_is_a_conflict() {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel())
        .publish("s", "1.5.0", rel())
        .publish("s", "2.0.0", rel())
        .publish("plug", "1.0.0", rel().dep(DepClass::Peer, "s", "^1.5.0"));
    let root = vec![prod("s", "1.0.0"), prod("plug", "^1.0.0")];
    let refused = refuse(
        &registry,
        &with_allow(input(root), &[("s", &["1", "2"])], 0),
    )
    .await;
    assert_eq!(kinds(&refused), ["peer_conflict"]);
}

#[tokio::test]
async fn the_cooldown_refuses_on_the_peers_path() {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel().published(Some(young())))
        .publish("s", "2.0.0", rel())
        .publish("plug", "1.0.0", rel().dep(DepClass::Peer, "s", "^2.0.0"));
    let root = vec![prod("s", "^1.0.0"), prod("plug", "^1.0.0")];
    let refused = refuse(&registry, &with_allow(input(root), &[], 1)).await;
    assert_eq!(kinds(&refused), ["cooldown"]);
}

#[tokio::test]
async fn the_cooldown_refuses_inside_a_slot_whose_candidates_are_all_young() {
    let registry = FixtureRegistry::new().publish("m", "3.0.0", rel()).publish(
        "m",
        "11.0.0",
        rel().published(Some(young())),
    );
    let (registry, input) = requirers(registry, &["^3.0.0", "^11.0.0"]);
    let input = with_allow(input, &[("m", &["3", "11"])], 1);
    let refused = refuse(&registry, &input).await;
    assert_eq!(kinds(&refused), ["cooldown"]);
}

/// An allowed pin dropped from the entry, while the requirement it served
/// sits on a line the entry also needs: the entry stays disjoint and
/// pastes.
#[tokio::test]
async fn dropped_pins_keep_the_entry_disjoint_and_pastable() {
    for (ranges, kind, entry) in [
        (["^2.4.0", "2.3.3"], "range_conflict", ["2.3.3", "2.4.1"]),
        (["^3.0.0", "2.3.3"], "line_conflict", ["2.3.3", "3"]),
    ] {
        let (registry, input) = requirers(m_lines().publish("m", "2.4.1", rel()), &ranges);
        let input = with_allow(input, &[("m", &["2.3.2", "2.3.3"])], 0);
        let (refused, _) = refuse_then_paste(&registry, &input).await;
        assert_eq!(kinds(&refused), [kind], "{ranges:?}");
        assert_eq!(block(&refused)["m"], entry, "{ranges:?}");
    }
}

/// A drop reason the spec can't give, and a drop on an optional peer.
#[tokio::test]
async fn the_invariant_check_refuses_wrong_dropped_absences() {
    let registry = FixtureRegistry::new().publish("z", "1.0.0", rel()).publish(
        "a",
        "1.0.0",
        rel()
            .dep(DepClass::Optional, "z", "^9.0.0")
            .dep(DepClass::OptionalPeer, "w", "^1.0.0"),
    );
    let input = input(vec![prod("a", "^1.0.0")]);
    let resolution = resolved(&registry, &input).await;
    let wrong = |class: DepClass, name: &str, reason: DropReason<ToyScheme>| {
        let mut planted = resolution.clone();
        planted
            .instances
            .get_mut(&id("a", "1.0.0"))
            .unwrap()
            .edges
            .get_mut(&class)
            .unwrap()
            .get_mut(name)
            .unwrap()
            .target = EdgeTarget::Absent(Absence::Dropped(reason));
        check_invariants(&input, &planted).err().unwrap_or_default()
    };
    let only_wrong_absence = |found: &[InvariantViolation<ToyScheme, String>]| {
        matches!(found, [InvariantViolation::WrongAbsence { .. }])
    };
    assert!(only_wrong_absence(&wrong(
        DepClass::Optional,
        "z",
        DropReason::NotRegistry {
            spec: "file:z".into()
        }
    )));
    assert!(only_wrong_absence(&wrong(
        DepClass::OptionalPeer,
        "w",
        DropReason::NoVersion {
            range: tr("^1.0.0")
        }
    )));
}

#[test]
fn toy_ranges_display_as_written_trimmed() {
    assert_eq!(tr("  ^1.0.0 || 2.0.0 ").to_string(), "^1.0.0 || 2.0.0");
}

/// Only a peer requires `s`, and the lock's one version misses it: the
/// locked slot path would pick nothing and leave the peer unbound.
#[tokio::test]
async fn a_peer_only_requirement_a_stale_lock_misses_is_selected_afresh() {
    let registry = FixtureRegistry::new()
        .publish("s", "1.0.0", rel())
        .publish("s", "2.0.0", rel())
        .publish("plug", "1.0.0", rel().dep(DepClass::Peer, "s", "^2.0.0"));
    let mut input = with_allow(
        input(vec![prod("plug", "^1.0.0")]),
        &[("s", &["1", "2"])],
        0,
    );
    input.preference = locked(&registry, &[("s", "1.0.0"), ("plug", "1.0.0")]);
    let resolution = resolved(&registry, &input).await;
    assert_eq!(picked(&resolution), ["plug@1.0.0", "s@2.0.0"]);
}

fn anchored_x(input: &mut Input, name: &str) {
    input.preference.insert(
        name.to_string(),
        vec![LockedVersion {
            version: tv("1.0.0"),
            manifest: LockedManifest::Anchored(an_anchor()),
        }],
    );
}

/// An anchor mismatch beside selections that never settle: the mismatch,
/// not `resolution_unsettled`, is what the run returns.
#[tokio::test]
async fn review_an_anchor_mismatch_outranks_an_unsettled_run() {
    let registry = FixtureRegistry::new()
        .publish("a", "1.0.0", rel())
        .publish("a", "2.0.0", rel().dep(DepClass::Prod, "b", "1.0.0"))
        .publish("b", "1.0.0", rel())
        .publish("b", "2.0.0", rel().dep(DepClass::Prod, "a", "1.0.0"))
        .publish("x", "1.0.0", rel())
        .fail_anchor("x", "1.0.0");
    let mut input = input(vec![
        prod("a", ">=1.0.0"),
        prod("b", ">=1.0.0"),
        prod("x", "^1.0.0"),
    ]);
    anchored_x(&mut input, "x");
    let result = run(&registry, &input).await;
    assert!(
        matches!(&result, Err(ResolveError::Source(e)) if e.name == "x"),
        "{result:?}"
    );
}

/// The same past the round cap.
#[tokio::test]
async fn review_an_anchor_mismatch_outranks_the_round_cap() {
    let mut registry = FixtureRegistry::new();
    let depth = MAX_RESOLVE_ROUNDS + 12;
    for i in 0..depth {
        let release = if i + 1 < depth {
            rel().dep(DepClass::Prod, &format!("n{:03}", i + 1), "^1.0.0")
        } else {
            rel()
        };
        registry = registry.publish(&format!("n{i:03}"), "1.0.0", release);
    }
    let registry = registry
        .publish("x", "1.0.0", rel())
        .fail_anchor("x", "1.0.0");
    let mut input = input(vec![prod("n000", "^1.0.0"), prod("x", "^1.0.0")]);
    anchored_x(&mut input, "x");
    let result = run(&registry, &input).await;
    assert!(
        matches!(&result, Err(ResolveError::Source(e)) if e.name == "x"),
        "{result:?}"
    );
}

/// Two names' mismatches: the first by name is returned.
#[tokio::test]
async fn review_the_first_anchor_mismatch_by_name_is_returned() {
    let registry = FixtureRegistry::new()
        .publish("x", "1.0.0", rel())
        .publish("y", "1.0.0", rel())
        .fail_anchor("x", "1.0.0")
        .fail_anchor("y", "1.0.0");
    let mut input = input(vec![prod("y", "^1.0.0"), prod("x", "^1.0.0")]);
    anchored_x(&mut input, "x");
    anchored_x(&mut input, "y");
    let result = run(&registry, &input).await;
    assert!(
        matches!(&result, Err(ResolveError::Source(e)) if e.name == "x"),
        "{result:?}"
    );
}

/// Settles round 2's claim. Round two sees x's root range `^1.0.0` and p's
/// required peer `^2.0.0`: the lock's 1.0.0 misses the peer, so
/// `locked_choice` returns None, no version meets both, and the peer
/// fallback's `pick_single(base)` re-picks the lock's 1.0.0 as a fresh
/// selection. The run must refuse (the peer conflicts), and the re-pick
/// reads the source's manifest, never the lock's. No settled graph
/// carries the re-pick: a later round that drops the peer keeps x again.
#[tokio::test]
async fn review_a_lock_version_re_picked_fresh_only_in_a_refused_run() {
    let registry = FixtureRegistry::new()
        .publish("x", "1.0.0", rel())
        .publish("x", "2.0.0", rel())
        .publish("p", "1.0.0", rel().dep(DepClass::Peer, "x", "^2.0.0"))
        .publish("z", "1.0.0", rel());
    let mut input = input(vec![prod("x", "^1.0.0"), prod("p", "1.0.0")]);
    let lock_manifest = rel().dep(DepClass::Prod, "z", "^1.0.0").manifest();
    input.preference.insert(
        "x".to_string(),
        vec![LockedVersion {
            version: tv("1.0.0"),
            manifest: LockedManifest::Held(Arc::new(lock_manifest)),
        }],
    );
    let result = run(&registry, &input).await;
    let Err(ResolveError::Refused(refused)) = &result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert!(
        refused
            .refusals
            .iter()
            .any(|r| matches!(r, ResolveRefusal::PeerConflict { .. })),
        "{refused:?}"
    );
    // The fresh re-pick read x@1.0.0's manifest from the source.
    assert_eq!(registry.calls("x").manifest, 1, "{:?}", registry.calls("x"));
    // (z was read in round one, while x was still kept with the lock's
    // manifest; the refusal carries no graph.)
}

/// A version picked fresh in one round and kept from the lock in a later
/// one carries the lock's held manifest, never the source's cached for the
/// fresh pick. Round one keeps x@1.0.0 and picks p@2.0.0 (a required peer
/// `x ^2.0.0`) and r (which needs p 1.0.0). Round two: the peer misses the
/// lock's 1.0.0, and the peer fallback re-picks 1.0.0 fresh (the source's
/// manifest, now cached), while p settles on 1.0.0 (no peer). Round three:
/// the peer is gone, x@1.0.0 is kept from the lock again, and its `z` edge
/// (the lock's manifest only) is in the graph.
#[tokio::test]
async fn a_version_kept_after_a_fresh_pick_carries_the_locks_manifest() {
    let registry = FixtureRegistry::new()
        .publish("x", "1.0.0", rel())
        .publish("x", "2.0.0", rel())
        .publish("p", "1.0.0", rel())
        .publish("p", "2.0.0", rel().dep(DepClass::Peer, "x", "^2.0.0"))
        .publish("r", "1.0.0", rel().dep(DepClass::Prod, "p", "1.0.0"))
        .publish("z", "1.0.0", rel());
    let mut input = input(vec![
        prod("x", "^1.0.0"),
        prod("p", ">=1.0.0"),
        prod("r", "^1.0.0"),
    ]);
    let lock_manifest = rel().dep(DepClass::Prod, "z", "^1.0.0").manifest();
    input.preference.insert(
        "x".to_string(),
        vec![LockedVersion {
            version: tv("1.0.0"),
            manifest: LockedManifest::Held(Arc::new(lock_manifest)),
        }],
    );
    let resolution = resolved(&registry, &input).await;
    assert_eq!(
        picked(&resolution),
        ["p@1.0.0", "r@1.0.0", "x@1.0.0", "z@1.0.0"]
    );
    let x = resolution
        .instances
        .iter()
        .find_map(|(id, i)| (id.to_string() == "x@1.0.0").then_some(i))
        .unwrap();
    assert_eq!(x.origin, Origin::Locked);
    assert_eq!(
        x.manifest.deps.len(),
        1,
        "the source's manifest, not the lock's"
    );
    // The fresh re-pick in round two read the source's manifest once.
    assert_eq!(registry.calls("x").manifest, 1);
}

/// A version picked fresh first and kept from the lock later: `x` is first
/// reached in round two (by `r`), while `p@2.0.0`'s required peer
/// `x ^2.0.0` is live, so the peer fallback picks x@1.0.0 fresh with the
/// source's manifest (no edges). Once p settles on 1.0.0 the peer is gone
/// and x@1.0.0 is kept from the lock, whose manifest adds `z`: the same
/// version with another manifest must retract and re-add its edges, or `z`
/// is never resolved and the graph misses an edge.
#[tokio::test]
async fn a_version_picked_fresh_then_kept_takes_the_locks_edges() {
    let registry = FixtureRegistry::new()
        .publish("x", "1.0.0", rel())
        .publish("x", "2.0.0", rel())
        .publish("p", "1.0.0", rel())
        .publish("p", "2.0.0", rel().dep(DepClass::Peer, "x", "^2.0.0"))
        .publish(
            "r",
            "1.0.0",
            rel()
                .dep(DepClass::Prod, "x", "^1.0.0")
                .dep(DepClass::Prod, "p", "1.0.0"),
        )
        .publish("z", "1.0.0", rel());
    let mut input = input(vec![prod("p", ">=1.0.0"), prod("r", "^1.0.0")]);
    let lock_manifest = rel().dep(DepClass::Prod, "z", "^1.0.0").manifest();
    input.preference.insert(
        "x".to_string(),
        vec![LockedVersion {
            version: tv("1.0.0"),
            manifest: LockedManifest::Held(Arc::new(lock_manifest)),
        }],
    );
    // `resolved` holds the graph to `check_invariants`.
    let resolution = resolved(&registry, &input).await;
    assert_eq!(
        picked(&resolution),
        ["p@1.0.0", "r@1.0.0", "x@1.0.0", "z@1.0.0"]
    );
    let x = resolution
        .instances
        .iter()
        .find_map(|(id, i)| (id.to_string() == "x@1.0.0").then_some(i))
        .unwrap();
    assert_eq!(x.origin, Origin::Locked);
    assert_eq!(x.manifest.deps.len(), 1);
    // The fresh pick in round two read the source's manifest.
    assert_eq!(registry.calls("x").manifest, 1);
}

// --- A property loop over random toy registries -------------------------------
// --- review 5d round 4: a property loop over random toy registries ---------------
//
// PROP_N cases (default 2000) from PROP_SEED; each run's outcome goes to
// PROP_OUT (one line per case) when set. Every resolved graph must pass
// `check_invariants` and place, passing `check_placement` unless it has a
// shape no tree holds (`run` asserts both), and every tenth case is re-run
// with jittered answers and must give the same outcome.

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[usize::try_from(self.below(items.len() as u64)).unwrap()]
    }
}

const PROP_NAMES: &[&str] = &["a", "b", "c", "d", "e"];
const PROP_VERSIONS: &[&str] = &["1.0.0", "1.1.0", "2.0.0"];
const PROP_RANGES: &[&str] = &[
    "^1.0.0", "^2.0.0", ">=1.0.0", "1.0.0", "~1.1.0", "1.1.0", "2.0.0",
];

fn prop_class(rng: &mut Rng) -> DepClass {
    match rng.below(10) {
        0..=5 => DepClass::Prod,
        6 | 7 => DepClass::Peer,
        8 => DepClass::OptionalPeer,
        _ => DepClass::Optional,
    }
}

fn prop_release(rng: &mut Rng, own: &str) -> ToyRelease {
    let mut release = rel();
    for _ in 0..rng.below(3) {
        let name = *rng.pick(PROP_NAMES);
        if name != own {
            release = release.dep(prop_class(rng), name, rng.pick(PROP_RANGES));
        }
    }
    if rng.chance(10) {
        release = release.deprecated();
    }
    release
}

fn prop_case(seed: u64) -> (FixtureRegistry, Input) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut registry = FixtureRegistry::new();
    let mut published: Vec<(&str, &str)> = Vec::new();
    for name in PROP_NAMES {
        for version in PROP_VERSIONS {
            if rng.chance(75) {
                registry = registry.publish(name, version, prop_release(&mut rng, name));
                published.push((name, version));
            }
        }
    }
    let mut root = Vec::new();
    for _ in 0..=rng.below(3) {
        let class = if rng.chance(20) {
            DepClass::Dev
        } else {
            DepClass::Prod
        };
        root.push(toy_dep(class, rng.pick(PROP_NAMES), rng.pick(PROP_RANGES)));
    }
    let mut input = input(root);
    for name in PROP_NAMES {
        if !rng.chance(55) {
            continue;
        }
        let mut locked = Vec::new();
        for _ in 0..=rng.below(2) {
            let version = *rng.pick(PROP_VERSIONS);
            let is_published = published.contains(&(name, version));
            let manifest = match rng.below(4) {
                0 if is_published => {
                    LockedManifest::Held(Arc::new(registry.manifest_of(name, version)))
                }
                0 | 1 => LockedManifest::Held(Arc::new(prop_release(&mut rng, name).manifest())),
                2 => {
                    if rng.chance(30) {
                        registry = registry.fail_anchor(name, version);
                    }
                    LockedManifest::Anchored(an_anchor())
                }
                _ => {
                    if rng.chance(20) {
                        registry = registry.fail_verify(name, version);
                    }
                    LockedManifest::Unanchored
                }
            };
            locked.push(LockedVersion {
                version: tv(version),
                manifest,
            });
        }
        input.preference.insert((*name).to_string(), locked);
        if rng.chance(15) {
            input.unlock.insert((*name).to_string());
        }
    }
    let slots: Vec<(&str, &[&str])> = PROP_NAMES
        .iter()
        .filter(|_| rng.chance(25))
        .map(|n| (*n, &["1", "2"][..]))
        .collect();
    if !slots.is_empty() {
        let preference = std::mem::take(&mut input.preference);
        let unlock = std::mem::take(&mut input.unlock);
        input = with_policy(input, &slots, 0, &[]);
        input.preference = preference;
        input.unlock = unlock;
    }
    (registry, input)
}

fn prop_outcome(result: &Result<Output, Error>) -> String {
    match result {
        Ok(resolution) => resolution
            .instances
            .iter()
            .map(|(id, i)| format!("{id}:{:?}:{}", i.origin, i.manifest.deps.len()))
            .collect::<Vec<_>>()
            .join(" "),
        Err(ResolveError::Source(e)) => format!("source {} {}", e.name, e.what),
        Err(ResolveError::Refused(refused)) => {
            let mut kinds: Vec<String> = refused
                .refusals
                .iter()
                .map(|r| {
                    format!("{r:?}")
                        .split([' ', '{', '('])
                        .next()
                        .unwrap_or("")
                        .to_string()
                })
                .collect();
            kinds.sort();
            format!("refused {}", kinds.join(","))
        }
    }
}

#[tokio::test]
async fn review_property_invariants_hold_over_random_registries() {
    let n: u64 = std::env::var("PROP_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    let base: u64 = std::env::var("PROP_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut lines = Vec::new();
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for seed in base..base + n {
        let (registry, input) = prop_case(seed);
        // `run` panics on an invariant violation of a resolved graph.
        let result = run(&registry, &input).await;
        // No copy of a resolved graph is extraneous to arborist's flags
        // (one only optional peers keep, which `npm ci` drops): the check's
        // `OptionalPeerOnly` against an independent reading.
        if let Ok(resolution) = &result {
            let tree = crate::place(resolution);
            let extraneous: Vec<_> = crate::copy_flags(resolution, &tree)
                .into_iter()
                .filter(|(_, f)| f.extraneous)
                .map(|(path, _)| path)
                .collect();
            assert!(
                extraneous.is_empty(),
                "seed {seed}: extraneous {extraneous:?}"
            );
        }
        // `run` placed a resolved graph, and confirmed a placement refusal on
        // the graph it refused; tally the refusals by kind and what the
        // search made of the graph.
        if let Err(ResolveError::Refused(refused)) = &result
            && refused.refusals.iter().any(is_placement_refusal)
        {
            let graph = resolve_unplaced(&registry, &input, 4).await.unwrap();
            let shape = crate::test_support::place_checked(&graph).1;
            *tally.entry(format!("unplaceable {shape:?}")).or_default() += 1;
            for kind in kinds(refused) {
                *tally.entry(format!("refusal {kind}")).or_default() += 1;
            }
            for refusal in &refused.refusals {
                if let ResolveRefusal::NoLayout { bound, .. } = refusal
                    && !bound.is_empty()
                {
                    *tally
                        .entry("no_layout for an optional-peer-only copy".into())
                        .or_default() += 1;
                }
            }
        }
        let outcome = prop_outcome(&result);
        let kind = outcome.split(' ').next().unwrap_or("").to_string();
        let kind = if kind.contains('@') {
            "resolved".to_string()
        } else {
            kind
        };
        *tally.entry(kind).or_default() += 1;
        if seed % 10 == 0 {
            let (registry, input) = prop_case(seed);
            let again = prop_outcome(&run(&registry.jitter(seed), &input).await);
            assert_eq!(
                outcome, again,
                "seed {seed}: jittered answers changed the outcome"
            );
        }
        lines.push(format!("{seed}\t{outcome}"));
    }
    if let Ok(path) = std::env::var("PROP_OUT") {
        std::fs::write(path, lines.join("\n") + "\n").unwrap();
    }
    eprintln!("tally {tally:?}");
}
