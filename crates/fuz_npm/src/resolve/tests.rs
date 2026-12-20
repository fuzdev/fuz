//! The npm adapter end to end: package documents in a `FixtureMetadata`
//! through `resolve`, real `NpmSemver`, and the approved texts.
//!
//! A version built with [`Doc::signed`] carries its real `dist` from
//! `testdata/signed_versions.json` (integrity, tarball, and the registry's
//! signatures, which verify offline against the shipped keys); its other
//! fields are the test's, since the registry signs only
//! `name@version:integrity`. [`Doc::unsigned`] stands in a sha512 and no
//! signatures, for runs that refuse before verifying and for locked versions.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::sync::OnceLock;

use serde_json::{Map, Value, json};

use fuz_package::{
    Absence, Changing, DepClass, EdgeTarget, Libc, LockedManifest, MetadataSource, Origin,
    PlatformToken, Refused, ResolveNote, ResolveRefusal, check_invariants,
};

use super::*;
use crate::registry::VERSION_INTEGRITY_DIFFERS;
use crate::registry::{Deprecation, Packument, PackumentSource, VersionDocument};
use crate::semver::NpmVersion;
use crate::{
    Doctype, FixtureMetadata, LockIntegrityCopy, MetadataCache, MetadataSession, OfflineMetadata,
    Registry, parse_lockfile, parse_timestamp,
};

mod bundle;
mod lock;
mod package_lock;

const SIGNED: &str = include_str!("testdata/signed_versions.json");

/// A sha512 SRI that parses, for unsigned versions.
const STAND_IN_SHA512: &str = "sha512-2YU/U7NOZETqZwyug2CM/tGF361yMEq6XwRvs1pArKGUixpLTbPKUN8oFuDi26Vtzj0QDuullT3NEAuRW4j0FQ==";

/// Before every cutoff the tests use: the `modified` shortcut answers.
const LONG_AGO: &str = "2026-12-01T00:00:00.000Z";

/// An hour before [`now`]: the shortcut can't answer a one-day window.
const AN_HOUR_AGO: &str = "2026-12-18T11:00:00.000Z";

fn signed_data() -> &'static Value {
    static DATA: OnceLock<Value> = OnceLock::new();
    DATA.get_or_init(|| serde_json::from_str(SIGNED).unwrap())
}

fn now() -> SystemTime {
    parse_timestamp("2026-12-18T12:00:00Z").unwrap()
}

/// One package's registry documents, built for a test.
#[derive(Debug, Clone)]
struct Doc {
    name: String,
    latest: Option<String>,
    modified: String,
    versions: Map<String, Value>,
    time: Map<String, Value>,
    own: BTreeMap<String, Value>,
}

impl Doc {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            latest: None,
            modified: LONG_AGO.to_string(),
            versions: Map::new(),
            time: Map::new(),
            own: BTreeMap::new(),
        }
    }

    fn put(mut self, version: &str, dist: Value, fields: Value) -> Self {
        let mut entry = json!({"name": self.name, "version": version});
        entry["dist"] = dist;
        let Value::Object(fields) = fields else {
            panic!("fields are an object");
        };
        for (k, v) in fields {
            entry[k] = v;
        }
        self.versions.insert(version.to_string(), entry);
        self
    }

    /// A version with its real `dist` and publish time from the testdata.
    fn signed(self, version: &str, fields: Value) -> Self {
        let real = &signed_data()[&self.name]["versions"][version];
        assert!(
            real.is_object(),
            "{}@{version} is not in the testdata",
            self.name
        );
        let time = signed_data()[&self.name]["time"][version].clone();
        let dist = json!({
            "integrity": real["integrity"],
            "tarball": real["tarball"],
            "signatures": real["signatures"],
        });
        let mut doc = self.put(version, dist, fields);
        if time.is_string() {
            doc.time.insert(version.to_string(), time);
        }
        doc
    }

    /// A version with a stand-in sha512 and no signatures.
    fn unsigned(self, version: &str, fields: Value) -> Self {
        let dist = json!({
            "integrity": STAND_IN_SHA512,
            "tarball": format!("https://registry.npmjs.org/{}/-/x-{version}.tgz", self.name),
        });
        self.put(version, dist, fields)
    }

    /// A version with no integrity at all.
    fn no_integrity(self, version: &str) -> Self {
        let dist = json!({
            "tarball": format!("https://registry.npmjs.org/{}/-/x-{version}.tgz", self.name),
        });
        self.put(version, dist, json!({}))
    }

    fn latest(mut self, version: &str) -> Self {
        self.latest = Some(version.to_string());
        self
    }

    fn modified(mut self, at: &str) -> Self {
        self.modified = at.to_string();
        self
    }

    fn no_time(mut self, version: &str) -> Self {
        self.time.remove(version);
        self
    }

    /// Serve no own document for `version`: the registry refuses it.
    fn withhold(mut self, version: &str) -> Self {
        self.own.insert(version.to_string(), Value::Null);
        self
    }

    /// Replace `version`'s own document (default: its entry, `libc` kept).
    fn own(mut self, version: &str, document: Value) -> Self {
        self.own.insert(version.to_string(), document);
        self
    }

    fn with(mut self, version: &str, f: impl FnOnce(&mut Value)) -> Self {
        f(self.versions.get_mut(version).unwrap());
        self
    }

    fn document(&self, full: bool) -> Vec<u8> {
        let versions: Map<String, Value> = self
            .versions
            .iter()
            .map(|(k, v)| {
                let mut v = v.clone();
                if !full {
                    // The abbreviated document carries no `libc`.
                    v.as_object_mut().unwrap().remove("libc");
                }
                (k.clone(), v)
            })
            .collect();
        let mut doc = json!({"name": self.name, "versions": versions, "modified": self.modified});
        if let Some(latest) = &self.latest {
            doc["dist-tags"] = json!({ "latest": latest });
        }
        if full {
            doc["time"] = Value::Object(self.time.clone());
        }
        serde_json::to_vec(&doc).unwrap()
    }
}

/// A registry serving `docs`: both documents of each, and a per-version
/// document for every version that declares `os` or `cpu`.
fn registry(docs: &[Doc]) -> NpmMetadata<FixtureMetadata> {
    let mut fixture = FixtureMetadata::new();
    for doc in docs {
        fixture = fixture
            .with(&doc.name, Doctype::Abbreviated, doc.document(false))
            .with(&doc.name, Doctype::Full, doc.document(true));
        for (version, entry) in &doc.versions {
            let own = doc.own.get(version).cloned().or_else(|| {
                (entry.get("os").is_some() || entry.get("cpu").is_some()).then(|| entry.clone())
            });
            if let Some(own) = own.filter(|own| !own.is_null()) {
                fixture = fixture.with_version_document(
                    &doc.name,
                    version,
                    serde_json::to_vec(&own).unwrap(),
                );
            }
        }
    }
    NpmMetadata::new(fixture)
}

fn project(manifest: &Value) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        serde_json::to_vec(manifest).unwrap(),
    )
    .unwrap();
    dir
}

fn with_lock(dir: &Path, lock: &Value) {
    std::fs::write(
        dir.join("package-lock.json"),
        serde_json::to_vec(lock).unwrap(),
    )
    .unwrap();
}

async fn run_with(
    dir: &Path,
    metadata: &NpmMetadata<FixtureMetadata>,
    prefer_lock: bool,
) -> Result<NpmResolution, FuziError> {
    let input = read_resolve_input(dir, prefer_lock, None, now())?;
    let result = resolve_input(&input, metadata).await;
    if let Ok(resolution) = &result {
        check_invariants(&input, resolution).unwrap();
    }
    result
}

async fn run(
    manifest: &Value,
    metadata: &NpmMetadata<FixtureMetadata>,
) -> Result<NpmResolution, FuziError> {
    let dir = project(manifest);
    run_with(dir.path(), metadata, false).await
}

async fn resolved(manifest: &Value, docs: &[Doc]) -> NpmResolution {
    match run(manifest, &registry(docs)).await {
        Ok(resolution) => resolution,
        Err(e) => panic!("{e}"),
    }
}

/// The run's refusal, rendered.
async fn refused(manifest: &Value, docs: &[Doc]) -> Box<Unresolvable> {
    match run(manifest, &registry(docs)).await {
        Err(FuziError::Unresolvable(u)) => u,
        Err(e) => panic!("{e}"),
        Ok(r) => panic!("resolved: {:?}", picked(&r)),
    }
}

fn picked(resolution: &NpmResolution) -> Vec<String> {
    resolution
        .instances
        .keys()
        .map(ToString::to_string)
        .collect()
}

fn instance<'a>(
    resolution: &'a NpmResolution,
    id: &str,
) -> &'a fuz_package::Instance<NpmSemver, PackageName, NpmExtra> {
    resolution
        .instances
        .iter()
        .find_map(|(k, v)| (k.to_string() == id).then_some(v))
        .unwrap_or_else(|| panic!("no {id} in {:?}", picked(resolution)))
}

fn edge<'a>(
    resolution: &'a NpmResolution,
    id: &str,
    class: DepClass,
    name: &str,
) -> &'a EdgeTarget<NpmSemver, PackageName> {
    &instance(resolution, id).edges[&class][&PackageName::parse(name).unwrap()].target
}

fn v(text: &str) -> NpmVersion {
    NpmVersion::parse(text).unwrap()
}

fn typescript(latest: &str) -> Doc {
    Doc::new("typescript")
        .signed("5.9.3", json!({}))
        .signed("7.1.0-beta", json!({}))
        .signed("7.1.1-rc", json!({}))
        .signed("7.1.2", json!({}))
        .latest(latest)
}

/// No cooldown, so the real publish times don't hold the picks back.
fn deps(dependencies: Value) -> Value {
    let mut manifest = json!({"fuz": {"cooldown": {"days": 0}}});
    manifest["dependencies"] = dependencies;
    manifest
}

// --- the candidate order with npm's versions --------------------------------

#[tokio::test]
async fn prereleases_and_the_tier_order() {
    for (latest, range, deprecate, want) in [
        // At or below `latest` first; a prerelease only where the range
        // names one on its triple.
        ("5.9.3", ">=5.0.0", &[][..], "5.9.3"),
        ("5.9.3", ">=7.0.0", &[][..], "7.1.2"),
        ("7.1.2", ">=5.0.0", &[][..], "7.1.2"),
        ("7.1.1-rc", ">=5.0.0", &[][..], "5.9.3"),
        ("7.1.2", "7.1.1-rc", &[][..], "7.1.1-rc"),
        ("7.1.2", ">=7.1.0-beta <7.1.2", &[][..], "7.1.0-beta"),
        ("7.1.2", "^7.1.0-beta", &[][..], "7.1.2"),
        // Deprecated after the rest on its side of `latest`.
        ("7.1.2", ">=5.0.0", &["7.1.2"][..], "5.9.3"),
        ("7.1.2", ">=5.0.0", &["7.1.2", "5.9.3"][..], "7.1.2"),
    ] {
        let mut doc = typescript(latest);
        for d in deprecate {
            doc = doc.with(d, |v| v["deprecated"] = json!("use another"));
        }
        let resolution = resolved(&deps(json!({ "typescript": range })), &[doc]).await;
        assert_eq!(
            picked(&resolution),
            [format!("typescript@{want}")],
            "latest {latest}, {range}, deprecated {deprecate:?}"
        );
        assert_eq!(
            instance(&resolution, &format!("typescript@{want}")).origin,
            Origin::New
        );
    }
}

#[tokio::test]
async fn deprecated_and_above_latest_picks_leave_notes() {
    let doc = typescript("5.9.3")
        .with("5.9.3", |v| v["deprecated"] = json!(true))
        .with("7.1.2", |v| v["deprecated"] = json!(""));
    // `""` is not deprecated (npm's truthiness): 7.1.2 is above `latest`.
    let resolution = resolved(
        &deps(json!({"typescript": ">=7.1.2"})),
        std::slice::from_ref(&doc),
    )
    .await;
    assert!(resolution.notes.iter().any(|n| matches!(n,
        ResolveNote::AbovePromoted { instance, promoted }
            if instance.version == v("7.1.2") && *promoted == v("5.9.3"))));
    assert!(
        !resolution
            .notes
            .iter()
            .any(|n| matches!(n, ResolveNote::Deprecated { .. }))
    );
    let resolution = resolved(&deps(json!({"typescript": "^5.0.0"})), &[doc]).await;
    assert!(resolution.notes.iter().any(|n| matches!(n,
        ResolveNote::Deprecated { instance } if instance.version == v("5.9.3"))));
    assert_eq!(
        instance(&resolution, "typescript@5.9.3")
            .manifest
            .extra
            .deprecated,
        Some(Deprecation::Flag)
    );
}

#[tokio::test]
async fn an_unusable_version_is_never_selected() {
    let doc = typescript("7.1.2").with("7.1.2", |v| {
        v["dist"]["integrity"] = json!("sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    });
    let resolution = resolved(
        &deps(json!({"typescript": ">=5.0.0"})),
        std::slice::from_ref(&doc),
    )
    .await;
    assert_eq!(picked(&resolution), ["typescript@5.9.3"]);
    let doc = doc.with("5.9.3", |v| {
        v["dist"]["tarball"] = json!("http://registry.npmjs.org/t.tgz");
    });
    let list = registry(&[doc])
        .versions(&PackageName::parse("typescript").unwrap())
        .await
        .unwrap();
    let marks: BTreeMap<String, Option<fuz_package::Unusable>> = list
        .versions
        .iter()
        .map(|p| (p.version.to_string(), p.unusable.clone()))
        .collect();
    assert_eq!(marks["7.1.2"], Some(fuz_package::Unusable::NoIntegrity));
    assert!(
        matches!(&marks["5.9.3"], Some(fuz_package::Unusable::ArtifactRefused { detail }) if !detail.is_empty()),
        "{:?}",
        marks["5.9.3"]
    );
    assert_eq!(marks["7.1.1-rc"], None);
    assert_eq!(list.promoted, Some(v("7.1.2")));
}

#[tokio::test]
async fn a_latest_tag_off_the_list_promotes_nothing() {
    let metadata = registry(&[typescript("9.9.9")]);
    let list = metadata
        .versions(&PackageName::parse("typescript").unwrap())
        .await
        .unwrap();
    assert_eq!(list.promoted, None);
    // Parsed once per name: a second ask reaches no document.
    metadata
        .versions(&PackageName::parse("typescript").unwrap())
        .await
        .unwrap();
    assert_eq!(metadata.session().source().calls("typescript"), (1, 0));
}

// --- peers -------------------------------------------------------------------

/// typescript-estree 8.76.0's real peers: a required `typescript`, an
/// optional `tsrs`, and an optional `npm:` alias `@typescript/native`.
fn estree() -> Doc {
    Doc::new("@typescript-eslint/typescript-estree")
        .signed(
            "8.76.0",
            json!({
                "peerDependencies": {
                    "tsrs": ">=7.1.0-beta.tsrs2",
                    "typescript": ">=4.8.4 <6.1.0",
                    "@typescript/native": "npm:typescript@>=7.1.0-dev.20261009.1 || >=7.1.0-beta <7.1.0-dev"
                },
                "peerDependenciesMeta": {
                    "tsrs": {"optional": true},
                    "@typescript/native": {"optional": true}
                }
            }),
        )
        .latest("8.76.0")
}

#[tokio::test]
async fn optional_peers_by_meta_and_the_alias_peer_never_resolved() {
    let metadata = registry(&[estree(), typescript("5.9.3")]);
    // No root `typescript`: the required peer alone selects it.
    let resolution = run(
        &deps(json!({"@typescript-eslint/typescript-estree": "8.76.0"})),
        &metadata,
    )
    .await
    .unwrap();
    assert_eq!(
        picked(&resolution),
        [
            "@typescript-eslint/typescript-estree@8.76.0",
            "typescript@5.9.3"
        ]
    );
    let id = "@typescript-eslint/typescript-estree@8.76.0";
    assert!(
        matches!(edge(&resolution, id, DepClass::Peer, "typescript"),
        EdgeTarget::Instance(i) if i.version == v("5.9.3"))
    );
    for optional in ["tsrs", "@typescript/native"] {
        assert!(
            matches!(
                edge(&resolution, id, DepClass::OptionalPeer, optional),
                EdgeTarget::Absent(Absence::NotRequired)
            ),
            "{optional}"
        );
        // Never resolved: no document asked for.
        assert_eq!(metadata.session().source().calls(optional), (0, 0));
    }
}

#[tokio::test]
async fn a_present_optional_peer_the_selection_misses_is_absent() {
    let plc = Doc::new("postcss-load-config")
        .signed(
            "6.0.1",
            json!({
                "peerDependencies": {"yaml": "^2.4.2", "postcss": ">=8.0.9"},
                "peerDependenciesMeta": {"yaml": {"optional": true}, "postcss": {"optional": true}}
            }),
        )
        .latest("6.0.1");
    let yaml = Doc::new("yaml")
        .signed("1.10.2", json!({}))
        .signed("1.10.3", json!({}))
        .signed("2.9.1", json!({}))
        .latest("2.9.1");
    // typescript (a signed stand-in) needs yaml 1, which nests under it, out
    // of plc's reach.
    let ts = Doc::new("typescript")
        .signed("5.9.3", json!({"dependencies": {"yaml": "^1.10.0"}}))
        .latest("5.9.3");
    let resolution = resolved(
        &deps(json!({"postcss-load-config": "^6.0.0", "typescript": "^5.9.0"})),
        &[plc, yaml, ts],
    )
    .await;
    assert_eq!(
        picked(&resolution),
        [
            "postcss-load-config@6.0.1",
            "typescript@5.9.3",
            "yaml@1.10.3"
        ]
    );
    assert!(matches!(
        edge(&resolution, "postcss-load-config@6.0.1", DepClass::OptionalPeer, "yaml"),
        EdgeTarget::Absent(Absence::Unsatisfied { selected }) if selected.len() == 1
    ));
}

// --- placement refusals -------------------------------------------------------

/// A manifest with no cooldown and `allow` as its allowances.
fn deps_allowing(dependencies: Value, allow: Value) -> Value {
    let mut manifest = deps(dependencies);
    manifest["fuz"]["allow_versions"] = allow;
    manifest
}

#[tokio::test]
async fn an_optional_peer_package_json_exposes_is_refused_with_no_allowance() {
    let plc = Doc::new("postcss-load-config")
        .signed(
            "6.0.1",
            json!({
                "peerDependencies": {"yaml": "^2.4.2"},
                "peerDependenciesMeta": {"yaml": {"optional": true}}
            }),
        )
        .latest("6.0.1");
    let yaml = Doc::new("yaml")
        .signed("1.10.3", json!({}))
        .signed("2.9.1", json!({}))
        .latest("2.9.1");
    let u = refused(
        &deps(json!({"postcss-load-config": "^6.0.0", "yaml": "^1.10.0"})),
        &[plc, yaml],
    )
    .await;
    assert_eq!(
        u.to_string(),
        "postcss-load-config@6.0.1's optional peer yaml ^2.4.2 does not match yaml@1.10.3, which package.json's yaml ^1.10.0 puts at the top of node_modules, where every package sees it — upgrade postcss-load-config@6.0.1, or change package.json's range for yaml"
    );
    let wire = u.refusals_wire();
    assert_eq!(wire.len(), 1);
    assert_eq!(wire[0].kind, RefusalKind::OptionalPeerExposed);
    assert_eq!(wire[0].package.as_deref(), Some("yaml"));
    assert!(u.allowance_wire().is_empty());
    assert_eq!(FuziError::Unresolvable(u).exit_code(), 65);
}

#[tokio::test]
async fn an_optional_peer_a_dependencys_peer_exposes_is_refused_beside_it() {
    let pkg_g = Doc::new("g")
        .unsigned("1.0.0", json!({"dependencies": {"f": "^1.0.0"}}))
        .latest("1.0.0");
    let pkg_f = Doc::new("f")
        .unsigned(
            "1.0.0",
            json!({
                "dependencies": {"d": "^1.0.0"},
                "peerDependencies": {"b": "^2.0.0"},
                "peerDependenciesMeta": {"b": {"optional": true}}
            }),
        )
        .latest("1.0.0");
    let pkg_d = Doc::new("d")
        .unsigned("1.0.0", json!({"peerDependencies": {"b": "^1.0.0"}}))
        .latest("1.0.0");
    let pkg_b = Doc::new("b").unsigned("1.0.0", json!({})).latest("1.0.0");
    let u = refused(&deps(json!({"g": "^1.0.0"})), &[pkg_g, pkg_f, pkg_d, pkg_b]).await;
    assert_eq!(
        u.to_string(),
        "f@1.0.0's optional peer b ^2.0.0 does not match b@1.0.0, which d@1.0.0's peer b ^1.0.0 puts beside d@1.0.0, a dependency of f@1.0.0, which sees it there — upgrade f@1.0.0 or d@1.0.0"
    );
}

#[tokio::test]
async fn an_optional_peer_exposed_beside_the_requirers_peer_says_peer() {
    let pkg_p = Doc::new("p")
        .unsigned(
            "1.0.0",
            json!({"dependencies": {"f": "^1.0.0", "d": "^1.0.0"}}),
        )
        .latest("1.0.0");
    let pkg_f = Doc::new("f")
        .unsigned(
            "1.0.0",
            json!({
                "peerDependencies": {"d": "^1.0.0", "b": "^2.0.0"},
                "peerDependenciesMeta": {"b": {"optional": true}}
            }),
        )
        .latest("1.0.0");
    let pkg_d = Doc::new("d")
        .unsigned("1.0.0", json!({"peerDependencies": {"b": "^1.0.0"}}))
        .latest("1.0.0");
    let pkg_b = Doc::new("b").unsigned("1.0.0", json!({})).latest("1.0.0");
    let u = refused(&deps(json!({"p": "^1.0.0"})), &[pkg_p, pkg_f, pkg_d, pkg_b]).await;
    assert_eq!(
        u.to_string(),
        "f@1.0.0's optional peer b ^2.0.0 does not match b@1.0.0, which d@1.0.0's peer b ^1.0.0 puts beside d@1.0.0, a peer of f@1.0.0, which sees it there — upgrade f@1.0.0 or d@1.0.0"
    );
}

#[tokio::test]
async fn an_optional_peer_exposed_at_the_top_through_peers_names_the_root_dependency() {
    let pkg_a = Doc::new("a")
        .unsigned("1.0.0", json!({"peerDependencies": {"b": "^1.0.0"}}))
        .latest("1.0.0");
    let pkg_b = Doc::new("b")
        .unsigned("1.0.0", json!({"peerDependencies": {"y": "^1.0.0"}}))
        .latest("1.0.0");
    let pkg_v = Doc::new("v")
        .unsigned(
            "1.0.0",
            json!({
                "peerDependencies": {"y": "^2.0.0"},
                "peerDependenciesMeta": {"y": {"optional": true}}
            }),
        )
        .latest("1.0.0");
    let pkg_y = Doc::new("y").unsigned("1.0.0", json!({})).latest("1.0.0");
    let u = refused(
        &deps(json!({"a": "^1.0.0", "v": "^1.0.0"})),
        &[pkg_a, pkg_b, pkg_v, pkg_y],
    )
    .await;
    assert_eq!(
        u.to_string(),
        "v@1.0.0's optional peer y ^2.0.0 does not match y@1.0.0, which b@1.0.0's peer y ^1.0.0 puts at the top of node_modules (b@1.0.0 sits there through a@1.0.0's peers), where every package sees it — upgrade v@1.0.0 or b@1.0.0"
    );
}

#[tokio::test]
async fn two_versions_the_top_must_hold_are_refused_with_no_allowance() {
    let pkg_c = Doc::new("c")
        .unsigned("1.0.0", json!({}))
        .unsigned("2.0.0", json!({}))
        .latest("2.0.0");
    let pkg_p = Doc::new("p")
        .unsigned(
            "1.0.0",
            json!({
                "peerDependencies": {"c": "^2.0.0"},
                "peerDependenciesMeta": {"c": {"optional": true}}
            }),
        )
        .latest("1.0.0");
    let pkg_q = Doc::new("q")
        .unsigned("1.0.0", json!({"dependencies": {"c": "^2.0.0"}}))
        .latest("1.0.0");
    let u = refused(
        &deps_allowing(
            json!({"c": "^1.0.0", "p": "^1.0.0", "q": "^1.0.0"}),
            json!({"c": ["1", "2"]}),
        ),
        &[pkg_c, pkg_p, pkg_q],
    )
    .await;
    assert_eq!(
        u.to_string(),
        "c: the top of node_modules holds one c, and package.json needs c@1.0.0 there (c ^1.0.0) and p@1.0.0's optional peer needs c@2.0.0 there (c ^2.0.0; q@1.0.0 brings it in) — upgrade p@1.0.0, or change package.json's range for c"
    );
    assert_eq!(u.refusals_wire()[0].kind, RefusalKind::TopSlotConflict);
    assert!(u.allowance_wire().is_empty());
}

/// Several packages bring the peer's line in: the body names each.
#[tokio::test]
async fn a_top_line_several_packages_bring_in_names_each() {
    let pkg_c = Doc::new("c")
        .unsigned("1.0.0", json!({}))
        .unsigned("2.0.0", json!({}))
        .latest("2.0.0");
    let pkg_p = Doc::new("p")
        .unsigned(
            "1.0.0",
            json!({
                "peerDependencies": {"c": "^2.0.0"},
                "peerDependenciesMeta": {"c": {"optional": true}}
            }),
        )
        .latest("1.0.0");
    let pkg_q = Doc::new("q")
        .unsigned("1.0.0", json!({"dependencies": {"c": "^2.0.0"}}))
        .latest("1.0.0");
    let pkg_r = Doc::new("r")
        .unsigned("1.0.0", json!({"dependencies": {"c": "^2.0.0"}}))
        .latest("1.0.0");
    let u = refused(
        &deps_allowing(
            json!({"c": "^1.0.0", "p": "^1.0.0", "q": "^1.0.0", "r": "^1.0.0"}),
            json!({"c": ["1", "2"]}),
        ),
        &[pkg_c, pkg_p, pkg_q, pkg_r],
    )
    .await;
    assert_eq!(
        u.to_string(),
        "c: the top of node_modules holds one c, and package.json needs c@1.0.0 there (c ^1.0.0) and p@1.0.0's optional peer needs c@2.0.0 there (c ^2.0.0; q@1.0.0 and r@1.0.0 bring it in) — upgrade p@1.0.0, or change package.json's range for c"
    );
}

#[tokio::test]
async fn a_graph_placement_builds_no_layout_for_is_refused_naming_the_peer() {
    let pkg_e = Doc::new("e")
        .unsigned(
            "1.0.0",
            json!({
                "peerDependencies": {"b": "^2.0.0"},
                "peerDependenciesMeta": {"b": {"optional": true}}
            }),
        )
        .unsigned("2.0.0", json!({"dependencies": {"d": "^1.0.0"}}))
        .latest("2.0.0");
    let pkg_d = Doc::new("d")
        .unsigned("1.0.0", json!({"dependencies": {"b": "^1.0.0"}}))
        .latest("1.0.0");
    let pkg_b = Doc::new("b")
        .unsigned("1.0.0", json!({"dependencies": {"e": "^1.0.0"}}))
        .latest("1.0.0");
    let u = refused(
        &deps_allowing(json!({"e": "^2.0.0"}), json!({"e": ["1", "2"]})),
        &[pkg_e, pkg_d, pkg_b],
    )
    .await;
    assert_eq!(
        u.to_string(),
        "fuzi builds no node_modules layout for this graph: none may exist, or one its placement rules don't build:\n  e@1.0.0's optional peer b ^2.0.0, which no selected b matches, must see no b\n— upgrade e@1.0.0"
    );
    let wire = u.refusals_wire();
    assert_eq!(wire[0].kind, RefusalKind::NoLayout);
    assert_eq!(wire[0].package.as_deref(), Some("b"));
}

#[tokio::test]
async fn a_copy_only_an_optional_peer_keeps_is_refused_as_no_layout() {
    let picomatch = Doc::new("picomatch")
        .unsigned("2.3.1", json!({}))
        .unsigned("4.0.3", json!({}))
        .latest("4.0.3");
    let users: Vec<Doc> = ["anymatch", "chokidar", "micromatch", "readdirp"]
        .into_iter()
        .map(|name| {
            Doc::new(name)
                .unsigned("1.0.0", json!({"dependencies": {"picomatch": "^2.0.0"}}))
                .latest("1.0.0")
        })
        .collect();
    let fdir = Doc::new("fdir")
        .unsigned(
            "6.5.0",
            json!({
                "peerDependencies": {"picomatch": "^4.0.0"},
                "peerDependenciesMeta": {"picomatch": {"optional": true}}
            }),
        )
        .latest("6.5.0");
    let tinyglobby = Doc::new("tinyglobby")
        .unsigned(
            "0.2.15",
            json!({"dependencies": {"fdir": "^6.5.0", "picomatch": "^4.0.3"}}),
        )
        .latest("0.2.15");
    let svelte_check = Doc::new("svelte-check")
        .unsigned("4.3.0", json!({"dependencies": {"fdir": "^6.2.0"}}))
        .latest("4.3.0");
    let mut docs = vec![picomatch, fdir, tinyglobby, svelte_check];
    docs.extend(users);
    let u = refused(
        &deps_allowing(
            json!({
                "anymatch": "^1.0.0", "chokidar": "^1.0.0", "micromatch": "^1.0.0",
                "readdirp": "^1.0.0", "tinyglobby": "^0.2.0", "svelte-check": "^4.0.0"
            }),
            json!({"picomatch": ["2", "4"]}),
        ),
        &docs,
    )
    .await;
    assert_eq!(
        u.to_string(),
        "fuzi builds no node_modules layout for this graph: none may exist, or one its placement rules don't build:\n  fdir@6.5.0's optional peer picomatch ^4.0.0 binds to picomatch@4.0.3, which only optional peers would keep where fdir@6.5.0 sees it (npm ci leaves such a copy out)\n— upgrade fdir@6.5.0"
    );
    let wire = u.refusals_wire();
    assert_eq!(wire[0].kind, RefusalKind::NoLayout);
    assert_eq!(wire[0].package.as_deref(), Some("picomatch"));
}

// --- bundled, libc -----------------------------------------------------------

#[tokio::test]
async fn bundled_names_are_no_registry_edges() {
    let names = [
        "@napi-rs/wasm-runtime",
        "@emnapi/core",
        "@emnapi/runtime",
        "@tybys/wasm-util",
        "@emnapi/wasi-threads",
        "tslib",
    ];
    let wasi = Doc::new("@tailwindcss/oxide-wasm32-wasi")
        .signed(
            "4.3.5",
            json!({
                "dependencies": {
                    "tslib": "^2.8.1", "@emnapi/core": "^1.11.3", "@emnapi/runtime": "^1.11.3",
                    "@tybys/wasm-util": "^0.10.3", "@emnapi/wasi-threads": "^1.2.3",
                    "@napi-rs/wasm-runtime": "^1.2.2"
                },
                "bundleDependencies": names,
            }),
        )
        .latest("4.3.5");
    let metadata = registry(&[wasi]);
    let resolution = run(
        &json!({"optionalDependencies": {"@tailwindcss/oxide-wasm32-wasi": "4.3.5"}}),
        &metadata,
    )
    .await
    .unwrap();
    let wasm = instance(&resolution, "@tailwindcss/oxide-wasm32-wasi@4.3.5");
    assert!(wasm.manifest.deps.is_empty(), "{:?}", wasm.manifest.deps);
    // npm's normalized array, in declared order.
    assert_eq!(wasm.manifest.extra.bundled, names);
    for name in names {
        assert_eq!(metadata.session().source().calls(name), (0, 0), "{name}");
    }
}

// --- bins --------------------------------------------------------------------

/// A fresh pick's `bin` is npm's normalized form, so `fuzi.lock`, the
/// projection, and the `.bin` link carry `bin/tsc`, never `./bin/tsc`; a
/// version kept from `package-lock.json` keeps the entry's `bin` as
/// written, as npm does.
#[tokio::test]
async fn a_fresh_picks_bins_are_normalized_and_a_kept_entrys_are_not() {
    let doc = Doc::new("typescript")
        .signed(
            "5.9.3",
            json!({"bin": {"tsc": "./bin/tsc", "@x/tsserver": "bin\\tsserver"}}),
        )
        .latest("5.9.3");
    let manifest = deps(json!({"typescript": "^5.0.0"}));
    let resolution = resolved(&manifest, std::slice::from_ref(&doc)).await;
    let bins = |resolution: &NpmResolution| -> Vec<(String, String)> {
        instance(resolution, "typescript@5.9.3")
            .manifest
            .bins
            .iter()
            .map(|(c, t)| (c.as_str().to_string(), t.as_str().to_string()))
            .collect()
    };
    assert_eq!(
        bins(&resolution),
        [
            ("tsc".to_string(), "bin/tsc".to_string()),
            ("tsserver".to_string(), "bin/tsserver".to_string())
        ]
    );
    let (_, tsc) = instance(&resolution, "typescript@5.9.3")
        .manifest
        .bins
        .first_key_value()
        .unwrap();
    assert_eq!(
        tsc.bin_link_text(&fuz_package::InstallPath::new("node_modules/typescript")),
        "../typescript/bin/tsc"
    );

    let real = &signed_data()["typescript"]["versions"]["5.9.3"];
    let dir = project(&manifest);
    with_lock(
        dir.path(),
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"typescript": "^5.0.0"}},
                "node_modules/typescript": {
                    "version": "5.9.3", "resolved": real["tarball"], "integrity": real["integrity"],
                    "bin": {"tsc": "./bin/tsc"}
                }
            }
        }),
    );
    let kept = run_with(dir.path(), &registry(&[doc]), true).await.unwrap();
    assert_eq!(bins(&kept), [("tsc".to_string(), "./bin/tsc".to_string())]);
}

/// An array `bin` with an element that isn't a string fails npm's
/// install; fuzi reads the version as malformed.
#[tokio::test]
async fn an_array_bin_with_a_non_string_element_is_malformed() {
    let doc = Doc::new("typescript")
        .signed("5.9.3", json!({"bin": ["bin/tsc", 3]}))
        .latest("5.9.3");
    let err = run(&deps(json!({"typescript": "^5.0.0"})), &registry(&[doc]))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("bin[1] is not a string (a number)"),
        "{err}"
    );
}

fn rolldown() -> Doc {
    Doc::new("@rolldown/binding-linux-x64-gnu")
        .signed(
            "1.5.1",
            json!({"os": ["linux"], "cpu": ["x64"], "libc": ["glibc"]}),
        )
        .signed(
            "1.5.0",
            json!({"os": ["linux"], "cpu": ["x64"], "libc": ["glibc"]}),
        )
        .latest("1.5.1")
}

#[tokio::test]
async fn libc_comes_from_the_per_version_document() {
    let metadata = registry(&[rolldown(), typescript("5.9.3")]);
    let resolution = run(
        &deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1", "typescript": "^5.0.0"})),
        &metadata,
    )
    .await
    .unwrap();
    let platform = &instance(&resolution, "@rolldown/binding-linux-x64-gnu@1.5.1")
        .manifest
        .platform;
    assert_eq!(platform.libc, [PlatformToken::Is(Libc::Glibc)]);
    assert_eq!(platform.os.len(), 1);
    let source = metadata.session().source();
    assert_eq!(source.version_calls("@rolldown/binding-linux-x64-gnu"), 1);
    // A version with no `os` or `cpu` reads no per-version document.
    assert_eq!(source.version_calls("typescript"), 0);
    assert!(
        instance(&resolution, "typescript@5.9.3")
            .manifest
            .platform
            .libc
            .is_empty()
    );
}

/// A registry `libc` holding a `null` beside a token reads as the one
/// token no detected libc matches, as the lock side reads it.
#[tokio::test]
async fn a_registry_libc_holding_a_null_matches_no_detected_libc() {
    let doc = rolldown().with("1.5.1", |v| v["libc"] = json!(["glibc", null]));
    let resolution = run(
        &deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1"})),
        &registry(&[doc]),
    )
    .await
    .unwrap();
    let platform = &instance(&resolution, "@rolldown/binding-linux-x64-gnu@1.5.1")
        .manifest
        .platform;
    assert_eq!(platform.libc, [PlatformToken::Is(Libc::Unrecognized)]);
}

#[tokio::test]
async fn a_per_version_integrity_mismatch_is_malformed() {
    let other =
        signed_data()["@rolldown/binding-linux-x64-gnu"]["versions"]["1.5.0"]["integrity"].clone();
    let doc = rolldown();
    let mut own = doc.versions["1.5.1"].clone();
    own["dist"]["integrity"] = other;
    let err = run(
        &deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1"})),
        &registry(&[doc.own("1.5.1", own)]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), "packument_malformed");
    assert_eq!(err.exit_code(), 65);
    assert_eq!(
        err.to_string(),
        "the registry's metadata for @rolldown/binding-linux-x64-gnu is malformed: the version document's integrity differs from the package document's"
    );
}

// --- the cooldown --------------------------------------------------------------

fn minimatch() -> Doc {
    Doc::new("minimatch")
        .signed("10.2.5", json!({}))
        .signed("10.2.6", json!({}))
        .signed("3.1.5", json!({}))
        .latest("10.2.6")
}

#[tokio::test]
async fn the_modified_shortcut_reads_no_full_document() {
    let metadata = registry(&[minimatch()]);
    let resolution = run(
        &json!({"dependencies": {"minimatch": "^10.2.0"}}),
        &metadata,
    )
    .await
    .unwrap();
    assert_eq!(picked(&resolution), ["minimatch@10.2.6"]);
    let source = metadata.session().source();
    assert_eq!(source.document_calls("minimatch", Doctype::Full), (0, 0));
    assert_eq!(
        source.document_calls("minimatch", Doctype::Abbreviated),
        (1, 0)
    );
}

#[tokio::test]
async fn a_recently_modified_document_takes_publish_times_from_the_full_one() {
    let metadata = registry(&[minimatch().modified(AN_HOUR_AGO)]);
    let resolution = run(
        &json!({"dependencies": {"minimatch": "^10.2.0"}}),
        &metadata,
    )
    .await
    .unwrap();
    assert_eq!(picked(&resolution), ["minimatch@10.2.6"]);
    // Fetched once; verification then checks the key against its time.
    assert_eq!(
        metadata
            .session()
            .source()
            .document_calls("minimatch", Doctype::Full),
        (1, 0)
    );
    assert!(
        metadata
            .session()
            .held(&PackageName::parse("minimatch").unwrap(), Doctype::Full)
            .is_some()
    );
}

#[tokio::test]
async fn a_release_inside_the_window_waits() {
    // 7.1.2 was published 2026-12-17T21:07:07.951Z, inside a day of `now`.
    let doc = typescript("7.1.2").modified(AN_HOUR_AGO);
    let manifest = json!({"dependencies": {"typescript": "^7.1.0"}});
    let u = refused(&manifest, std::slice::from_ref(&doc)).await;
    assert_eq!(
        u.to_string(),
        "typescript: every version satisfying ^7.1.0 was published less than 1 day ago; typescript@7.1.2 qualifies at 2026-12-18T21:07:07Z — wait, or exempt typescript in package.json \"fuz\".cooldown.exempt"
    );
    let err = FuziError::Unresolvable(u);
    assert_eq!(err.exit_code(), 75);
    assert_eq!(err.kind(), "unresolvable");
    // Exempted, it resolves.
    let exempt = json!({
        "dependencies": {"typescript": "^7.1.0"},
        "fuz": {"cooldown": {"exempt": {"typescript": "name"}}}
    });
    assert_eq!(
        picked(&resolved(&exempt, std::slice::from_ref(&doc)).await),
        ["typescript@7.1.2"]
    );
    // A window of 3 days says so.
    let three = json!({
        "dependencies": {"typescript": "^7.1.0"},
        "fuz": {"cooldown": {"days": 3}}
    });
    assert!(
        refused(&three, &[doc])
            .await
            .to_string()
            .contains("less than 3 days ago")
    );
}

#[tokio::test]
async fn a_release_with_no_publish_time_is_never_new() {
    let doc = typescript("7.1.2").modified(AN_HOUR_AGO).no_time("7.1.2");
    let u = refused(&json!({"dependencies": {"typescript": "^7.1.0"}}), &[doc]).await;
    assert_eq!(
        u.to_string(),
        "typescript: typescript@7.1.2 satisfies ^7.1.0, but the registry gives no publish time for it, so fuzi can't tell its age — exempt typescript in package.json \"fuz\".cooldown.exempt, or narrow the range"
    );
    assert_eq!(FuziError::Unresolvable(u).exit_code(), 65);
}

// --- verification and the lock -----------------------------------------------

fn tampered(doc: Doc, version: &str) -> Doc {
    doc.with(version, |v| {
        let sig = v["dist"]["signatures"][0]["sig"]
            .as_str()
            .unwrap()
            .to_string();
        let flipped = if sig.starts_with('M') {
            sig.replacen('M', "N", 1)
        } else {
            sig.replacen(sig.chars().next().unwrap(), "M", 1)
        };
        v["dist"]["signatures"][0]["sig"] = json!(flipped);
    })
}

fn minimatch_lock() -> Value {
    let real = &signed_data()["minimatch"]["versions"]["10.2.6"];
    json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"minimatch": "^10.2.0"}},
            "node_modules/minimatch": {
                "version": "10.2.6",
                "resolved": real["tarball"],
                "integrity": real["integrity"],
            }
        }
    })
}

#[tokio::test]
async fn a_new_selection_is_verified_and_a_locked_one_is_not() {
    let manifest = json!({"dependencies": {"minimatch": "^10.2.0"}});
    let err = run(&manifest, &registry(&[tampered(minimatch(), "10.2.6")]))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), "registry_signature_invalid", "{err}");
    // Locked: kept from the lock with no fetch at all, never verified.
    let dir = project(&manifest);
    with_lock(dir.path(), &minimatch_lock());
    let metadata = registry(&[tampered(minimatch(), "10.2.6")]);
    let resolution = run_with(dir.path(), &metadata, true).await.unwrap();
    assert_eq!(picked(&resolution), ["minimatch@10.2.6"]);
    assert_eq!(
        instance(&resolution, "minimatch@10.2.6").origin,
        Origin::Locked
    );
    assert_eq!(metadata.session().source().calls("minimatch"), (0, 0));
}

/// npm writes lock entries with neither `resolved` nor `integrity`: the
/// version is still pinned, its manifest read from the source.
#[tokio::test]
async fn a_lock_entry_without_resolved_or_integrity_still_pins_its_version() {
    let manifest = json!({"dependencies": {"minimatch": "^10.2.0"}});
    let lock = json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"minimatch": "^10.2.0"}},
            "node_modules/minimatch": {"version": "10.2.5", "dev": true, "license": "ISC"}
        }
    });
    let raw = parse_lockfile(&lock.to_string()).unwrap();
    let preference = lock_preference(&raw).unwrap();
    let pinned = &preference[&PackageName::parse("minimatch").unwrap()];
    assert_eq!(pinned.len(), 1);
    assert_eq!(pinned[0].version.to_string(), "10.2.5");
    assert!(matches!(pinned[0].manifest, LockedManifest::Unanchored));
    let dir = project(&manifest);
    with_lock(dir.path(), &lock);
    let metadata = registry(&[minimatch()]);
    let resolution = run_with(dir.path(), &metadata, true).await.unwrap();
    // Kept below the newest (10.2.6), with the registry's manifest.
    assert_eq!(picked(&resolution), ["minimatch@10.2.5"]);
    let kept = instance(&resolution, "minimatch@10.2.5");
    assert_eq!(kept.origin, Origin::Locked);
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    assert_eq!(
        kept.manifest.extra.integrity.to_sri(),
        real["integrity"].as_str().unwrap()
    );
    assert_eq!(metadata.session().source().calls("minimatch").0, 1);
}

/// A copy of a version that carries a manifest fills one that doesn't; a
/// `resolved` outside the registry pins nothing, integrity or not.
#[test]
fn a_pin_without_a_manifest_takes_one_from_another_copy() {
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    let raw = parse_lockfile(
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/minimatch": {"version": "10.2.5"},
                "node_modules/a/node_modules/minimatch": {
                    "version": "10.2.5",
                    "resolved": real["tarball"], "integrity": real["integrity"]
                },
                "node_modules/g": {"version": "1.0.0", "resolved": "git+https://example.com/g.git#abc"}
            }
        })
        .to_string(),
    )
    .unwrap();
    let preference = lock_preference(&raw).unwrap();
    let names: Vec<String> = preference.keys().map(ToString::to_string).collect();
    assert_eq!(names, ["minimatch"]);
    let pinned = &preference[&PackageName::parse("minimatch").unwrap()];
    assert_eq!(pinned.len(), 1);
    assert!(matches!(pinned[0].manifest, LockedManifest::Held(_)));
}

/// The fill-in branch: the copy without a manifest sorts first
/// (`node_modules/minimatch` < `node_modules/z/...`), the one with it
/// second, and the pin ends with the manifest.
#[test]
fn review_a_manifest_fills_a_pin_seen_first() {
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    let raw = parse_lockfile(
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/minimatch": {"version": "10.2.5"},
                "node_modules/z/node_modules/minimatch": {
                    "version": "10.2.5",
                    "resolved": real["tarball"], "integrity": real["integrity"]
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let preference = lock_preference(&raw).unwrap();
    let pinned = &preference[&PackageName::parse("minimatch").unwrap()];
    assert_eq!(pinned.len(), 1);
    assert!(matches!(pinned[0].manifest, LockedManifest::Held(_)));
}

/// A version's copies rank by how far the lock anchors them: the
/// integrity beats the version alone, whichever comes first.
#[test]
fn the_most_anchored_copy_of_a_version_counts() {
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    for (first, second) in [
        (
            json!({"version": "10.2.5", "integrity": real["integrity"]}),
            json!({"version": "10.2.5"}),
        ),
        (
            json!({"version": "10.2.5"}),
            json!({"version": "10.2.5", "integrity": real["integrity"]}),
        ),
    ] {
        let raw = parse_lockfile(
            &json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/minimatch": first,
                    "node_modules/z/node_modules/minimatch": second
                }
            })
            .to_string(),
        )
        .unwrap();
        let preference = lock_preference(&raw).unwrap();
        let pinned = &preference[&PackageName::parse("minimatch").unwrap()];
        assert_eq!(pinned.len(), 1);
        let LockedManifest::Anchored(anchor) = &pinned[0].manifest else {
            panic!("{:?}", pinned[0].manifest);
        };
        assert_eq!(anchor.to_sri(), real["integrity"].as_str().unwrap());
    }
}

/// Copies of one version that disagree on integrity refuse the lock,
/// whichever copy comes first and whether the copies carry manifests or
/// integrities alone: each distinct integrity once, as the lock wrote it,
/// with the first key carrying it.
#[test]
fn copies_that_disagree_on_integrity_refuse_the_lock() {
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    let other = &signed_data()["minimatch"]["versions"]["10.2.6"]["integrity"];
    let held = |integrity: &Value| json!({"version": "10.2.5", "resolved": real["tarball"], "integrity": integrity});
    let anchored = |integrity: &Value| json!({"version": "10.2.5", "integrity": integrity});
    let text = |v: &Value| v.as_str().unwrap().to_string();
    for (first, second, order) in [
        (
            held(&real["integrity"]),
            held(other),
            [&real["integrity"], other],
        ),
        (
            held(&real["integrity"]),
            anchored(other),
            [&real["integrity"], other],
        ),
        (
            anchored(other),
            held(&real["integrity"]),
            [other, &real["integrity"]],
        ),
        (
            anchored(&real["integrity"]),
            anchored(other),
            [&real["integrity"], other],
        ),
    ] {
        let raw = parse_lockfile(
            &json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/minimatch": first,
                    "node_modules/y/node_modules/minimatch": second,
                    "node_modules/z/node_modules/minimatch": held(&real["integrity"])
                }
            })
            .to_string(),
        )
        .unwrap();
        let err = lock_preference(&raw).unwrap_err();
        assert_eq!(err.kind(), "lock_integrity_conflict", "{err}");
        assert_eq!(err.exit_code(), 65);
        let FuziError::LockIntegrityConflict {
            name,
            version,
            copies,
        } = &err
        else {
            panic!("{err:?}");
        };
        assert_eq!((name.as_str(), version.as_str()), ("minimatch", "10.2.5"));
        assert_eq!(
            copies,
            &[
                LockIntegrityCopy {
                    path: "node_modules/minimatch".into(),
                    integrity: text(order[0]),
                },
                LockIntegrityCopy {
                    path: "node_modules/y/node_modules/minimatch".into(),
                    integrity: text(order[1]),
                },
            ]
        );
        assert_eq!(
            err.to_string(),
            format!(
                "minimatch@10.2.5: package-lock.json pins two integrities for this version ({} at node_modules/minimatch, {} at node_modules/y/node_modules/minimatch) — the lock contradicts itself, so one copy was altered; do not install it until you know which",
                text(order[0]),
                text(order[1]),
            )
        );
    }
}

/// Three integrities for one version are each named, counted as a
/// numeral; of two conflicting versions, the first in name order is
/// refused.
#[test]
fn three_integrities_are_counted_and_the_first_version_refuses() {
    let versions = &signed_data()["minimatch"]["versions"];
    let integrity = |v: &str| versions[v]["integrity"].clone();
    let raw = parse_lockfile(
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/minimatch": {"version": "10.2.5", "integrity": integrity("10.2.5")},
                "node_modules/x/node_modules/minimatch": {"version": "10.2.5", "integrity": integrity("10.2.6")},
                "node_modules/y/node_modules/minimatch": {"version": "10.2.5", "integrity": integrity("10.2.5")},
                "node_modules/z/node_modules/minimatch": {"version": "10.2.5", "integrity": integrity("9.0.9")},
                "node_modules/zz": {"version": "1.0.0", "integrity": integrity("10.2.5")},
                "node_modules/q/node_modules/zz": {"version": "1.0.0", "integrity": integrity("10.2.6")}
            }
        })
        .to_string(),
    )
    .unwrap();
    let err = lock_preference(&raw).unwrap_err();
    let text = |v: &str| integrity(v).as_str().unwrap().to_string();
    assert_eq!(
        err.to_string(),
        format!(
            "minimatch@10.2.5: package-lock.json pins 3 integrities for this version ({} at node_modules/minimatch, {} at node_modules/x/node_modules/minimatch, {} at node_modules/z/node_modules/minimatch) — the lock contradicts itself, so one copy was altered; do not install it until you know which",
            text("10.2.5"),
            text("10.2.6"),
            text("9.0.9"),
        )
    );
}

/// A conflict names each integrity as the lock wrote it, not re-encoded.
#[test]
fn a_conflict_names_each_integrity_as_the_lock_wrote_it() {
    let versions = &signed_data()["minimatch"]["versions"];
    let spelled = format!(
        "{} sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        versions["10.2.5"]["integrity"].as_str().unwrap()
    );
    let raw = parse_lockfile(
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/minimatch": {"version": "10.2.5", "integrity": spelled},
                "node_modules/y/node_modules/minimatch": {
                    "version": "10.2.5", "integrity": versions["10.2.6"]["integrity"]
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let FuziError::LockIntegrityConflict { copies, .. } = lock_preference(&raw).unwrap_err() else {
        panic!("not a conflict");
    };
    assert_eq!(copies[0].integrity, spelled);
}

/// A copy the preference leaves out for a field unrelated to its bytes (a
/// bin or platform token that doesn't convert, `bundleDependencies`)
/// still counts toward a conflict, and is still left out of the
/// preference when nothing conflicts.
#[test]
fn a_copy_left_out_of_the_preference_still_counts_toward_a_conflict() {
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    let other = &signed_data()["minimatch"]["versions"]["10.2.6"]["integrity"];
    let odd = |integrity: &Value, field: &str, value: Value| {
        let mut entry =
            json!({"version": "10.2.5", "resolved": real["tarball"], "integrity": integrity});
        entry[field] = value;
        entry
    };
    for (field, value) in [
        ("bin", json!({"../evil": "x.js"})),
        ("os", json!([""])),
        ("bundleDependencies", json!(["x"])),
    ] {
        let lock = |copy: Value| {
            parse_lockfile(
                &json!({
                    "lockfileVersion": 3,
                    "packages": {
                        "": {},
                        "node_modules/minimatch": {"version": "10.2.5", "integrity": real["integrity"]},
                        "node_modules/q/node_modules/minimatch": copy
                    }
                })
                .to_string(),
            )
            .unwrap()
        };
        let err = lock_preference(&lock(odd(other, field, value.clone()))).unwrap_err();
        assert_eq!(err.kind(), "lock_integrity_conflict", "{field}: {err}");
        assert_eq!(err.exit_code(), 65, "{field}");
        // Alone, the odd copy pins nothing.
        let alone = parse_lockfile(
            &json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/q/node_modules/minimatch": odd(&real["integrity"], field, value)
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(lock_preference(&alone).unwrap().is_empty(), "{field}");
    }
}

/// Copies that agree still anchor the version, however each spells its
/// integrity (a second, sha1 token is no conflict), and a copy from another
/// source (a `resolved` the policy refuses) conflicts with nothing.
#[test]
fn copies_that_agree_on_integrity_anchor_the_version() {
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    let other = &signed_data()["minimatch"]["versions"]["10.2.6"]["integrity"];
    let spelled = format!(
        "{} sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        real["integrity"].as_str().unwrap()
    );
    let raw = parse_lockfile(
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/minimatch": {"version": "10.2.5", "integrity": real["integrity"]},
                "node_modules/y/node_modules/minimatch": {"version": "10.2.5", "integrity": spelled},
                "node_modules/z/node_modules/minimatch": {
                    "version": "10.2.5", "resolved": real["tarball"], "integrity": real["integrity"]
                },
                "node_modules/g/node_modules/minimatch": {
                    "version": "10.2.5", "resolved": "git+https://example.com/m.git#abc", "integrity": other
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let preference = lock_preference(&raw).unwrap();
    let pinned = &preference[&PackageName::parse("minimatch").unwrap()];
    assert_eq!(pinned.len(), 1);
    let LockedManifest::Held(manifest) = &pinned[0].manifest else {
        panic!("{:?}", pinned[0].manifest);
    };
    assert_eq!(
        manifest.extra.integrity.to_sri(),
        real["integrity"].as_str().unwrap()
    );
}

/// The refusal ends the run as the lock is read: nothing is selected, and
/// no source is asked.
#[tokio::test]
async fn a_lock_that_contradicts_itself_ends_the_run_before_any_selection() {
    let manifest = json!({"dependencies": {"minimatch": "^10.2.0"}});
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    let other = &signed_data()["minimatch"]["versions"]["10.2.6"]["integrity"];
    let lock = json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"minimatch": "^10.2.0"}},
            "node_modules/minimatch": {"version": "10.2.5", "integrity": real["integrity"]},
            "node_modules/y/node_modules/minimatch": {"version": "10.2.5", "integrity": other}
        }
    });
    let dir = project(&manifest);
    with_lock(dir.path(), &lock);
    let metadata = registry(&[minimatch()]);
    let err = run_with(dir.path(), &metadata, true).await.unwrap_err();
    assert_eq!(err.kind(), "lock_integrity_conflict", "{err}");
    assert_eq!(metadata.session().source().calls("minimatch"), (0, 0));
}

/// A held pin carries the lock entry's `deprecated`, as the registry's
/// manifest would.
#[test]
fn a_held_pin_carries_the_entrys_deprecation() {
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    for (deprecated, want) in [
        (json!("use 11"), Some("use 11")),
        (json!(true), Some("")),
        (json!(false), None),
    ] {
        let raw = parse_lockfile(
            &json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/minimatch": {
                        "version": "10.2.5", "resolved": real["tarball"],
                        "integrity": real["integrity"], "deprecated": deprecated
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        let preference = lock_preference(&raw).unwrap();
        let LockedManifest::Held(manifest) =
            &preference[&PackageName::parse("minimatch").unwrap()][0].manifest
        else {
            panic!("a held pin");
        };
        assert_eq!(
            manifest.extra.deprecated.as_ref().map(Deprecation::message),
            want,
            "{deprecated}"
        );
    }
}

/// A held pin carries the lock entry's `engines` and raw `libc`, so a
/// version kept from `package-lock.json` writes into `fuzi.lock` what a
/// fresh pick of it would.
#[test]
fn a_held_pin_carries_the_entrys_engines_and_libc() {
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    for (engines, libc, want_engines, want_libc) in [
        (
            json!({"node": "20 || >=22"}),
            json!(["glibc", null]),
            Some(json!({"node": "20 || >=22"})),
            vec![Some("glibc".to_string()), None],
        ),
        (
            json!({}),
            json!("musl"),
            None,
            vec![Some("musl".to_string())],
        ),
        (json!([]), json!([null]), None, vec![None]),
    ] {
        let raw = parse_lockfile(
            &json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/minimatch": {
                        "version": "10.2.5", "resolved": real["tarball"],
                        "integrity": real["integrity"], "engines": engines,
                        "os": ["linux"], "libc": libc
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        let preference = lock_preference(&raw).unwrap();
        let LockedManifest::Held(manifest) =
            &preference[&PackageName::parse("minimatch").unwrap()][0].manifest
        else {
            panic!("a held pin");
        };
        assert_eq!(manifest.extra.engines, want_engines, "{engines}");
        assert_eq!(manifest.extra.libc, want_libc, "{libc}");
    }
}

/// A pin the lock gives no integrity for takes its integrity from the
/// registry: that is a new `name@version:integrity` fact, so its registry
/// signature must be checked like a new selection's.
#[tokio::test]
async fn review_a_pin_without_lock_integrity_is_verified() {
    let manifest = json!({"dependencies": {"minimatch": "^10.2.0"}});
    let lock = json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"minimatch": "^10.2.0"}},
            "node_modules/minimatch": {"version": "10.2.5"}
        }
    });
    let dir = project(&manifest);
    with_lock(dir.path(), &lock);
    let metadata = registry(&[tampered(minimatch(), "10.2.5")]);
    let err = run_with(dir.path(), &metadata, true).await.unwrap_err();
    assert_eq!(err.kind(), "registry_signature_invalid", "{err}");
}

/// An entry with `integrity` and no `resolved` (npm's
/// `omit-lockfile-registry-resolved`), one way or the other.
fn integrity_only_lock(integrity: &Value) -> Value {
    json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"minimatch": "^10.2.0"}},
            "node_modules/minimatch": {"version": "10.2.5", "integrity": integrity}
        }
    })
}

/// The lock's integrity anchors the bytes: the registry's integrity for
/// the pin must not silently replace it. Another one ends the run.
#[tokio::test]
async fn review_a_lock_integrity_without_resolved_is_kept() {
    let manifest = json!({"dependencies": {"minimatch": "^10.2.0"}});
    let other = signed_data()["minimatch"]["versions"]["10.2.6"]["integrity"].clone();
    let dir = project(&manifest);
    with_lock(dir.path(), &integrity_only_lock(&other));
    let metadata = registry(&[minimatch()]);
    let err = run_with(dir.path(), &metadata, true).await.unwrap_err();
    assert_eq!(err.kind(), "lock_integrity_differs", "{err}");
    assert_eq!(err.exit_code(), 65);
    let real = signed_data()["minimatch"]["versions"]["10.2.5"]["integrity"].clone();
    assert_eq!(
        err.to_string(),
        format!(
            "minimatch@10.2.5: package-lock.json pins integrity {}, but the registry's metadata gives {} — the lock came from another registry, or one of the two was altered; do not install it until you know which",
            other.as_str().unwrap(),
            real.as_str().unwrap()
        )
    );
}

/// The same integrity in the lock and the registry: the pin is anchored,
/// so it is kept without a signature check (a tampered signature passes).
#[tokio::test]
async fn a_lock_integrity_the_registry_matches_anchors_the_pin() {
    let manifest = json!({"dependencies": {"minimatch": "^10.2.0"}});
    let real = &signed_data()["minimatch"]["versions"]["10.2.5"];
    let dir = project(&manifest);
    with_lock(dir.path(), &integrity_only_lock(&real["integrity"]));
    let metadata = registry(&[tampered(minimatch(), "10.2.5")]);
    let resolution = run_with(dir.path(), &metadata, true).await.unwrap();
    assert_eq!(picked(&resolution), ["minimatch@10.2.5"]);
    let kept = instance(&resolution, "minimatch@10.2.5");
    assert_eq!(kept.origin, Origin::Locked);
    assert_eq!(
        kept.manifest.extra.integrity.to_sri(),
        real["integrity"].as_str().unwrap()
    );
}

#[tokio::test]
async fn a_locked_manifest_keeps_its_optional_peers_optional() {
    // Locked estree and typescript: zero calls for any name, and the
    // optional peers read from the entry's `peerDependenciesMeta` stay
    // unresolved (read as required, `tsrs` would be fetched and refused).
    let manifest = json!({"dependencies": {
        "@typescript-eslint/typescript-estree": "8.76.0", "typescript": "^5.0.0"
    }});
    let estree_real = &signed_data()["@typescript-eslint/typescript-estree"]["versions"]["8.76.0"];
    let ts_real = &signed_data()["typescript"]["versions"]["5.9.3"];
    let lock = json!({
        "lockfileVersion": 3,
        "packages": {
            "": manifest["dependencies"].clone(),
            "node_modules/@typescript-eslint/typescript-estree": {
                "version": "8.76.0",
                "resolved": estree_real["tarball"],
                "integrity": estree_real["integrity"],
                "peerDependencies": {"tsrs": ">=7.1.0-beta.tsrs2", "typescript": ">=4.8.4 <6.1.0"},
                "peerDependenciesMeta": {"tsrs": {"optional": true}}
            },
            "node_modules/typescript": {
                "version": "5.9.3",
                "resolved": ts_real["tarball"],
                "integrity": ts_real["integrity"],
                "bin": {"tsc": "bin/tsc"}
            },
            "node_modules/linked": {"link": true, "resolved": "../linked"},
            "node_modules/bad": {"version": "1.0.0", "resolved": "http://x/a.tgz", "integrity": STAND_IN_SHA512}
        }
    });
    let dir = project(&manifest);
    with_lock(dir.path(), &lock);
    let metadata = registry(&[]);
    let resolution = run_with(dir.path(), &metadata, true).await.unwrap();
    assert_eq!(
        picked(&resolution),
        [
            "@typescript-eslint/typescript-estree@8.76.0",
            "typescript@5.9.3"
        ]
    );
    assert!(matches!(
        edge(
            &resolution,
            "@typescript-eslint/typescript-estree@8.76.0",
            DepClass::OptionalPeer,
            "tsrs"
        ),
        EdgeTarget::Absent(Absence::NotRequired)
    ));
    let ts = instance(&resolution, "typescript@5.9.3");
    assert_eq!(ts.manifest.bins.len(), 1);
    assert_eq!(
        ts.manifest.extra.resolved,
        ts_real["tarball"].as_str().unwrap()
    );
    for name in ["typescript", "tsrs", "@typescript-eslint/typescript-estree"] {
        assert_eq!(metadata.session().source().calls(name), (0, 0), "{name}");
    }
    // The preference left out the link and the entry the policy refuses.
    let raw = parse_lockfile(&serde_json::to_string(&lock).unwrap()).unwrap();
    let names: Vec<String> = lock_preference(&raw)
        .unwrap()
        .keys()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        names,
        ["@typescript-eslint/typescript-estree", "typescript"]
    );
}

#[tokio::test]
async fn an_alias_entry_is_preferred_under_its_real_name() {
    let real = &signed_data()["typescript"]["versions"]["5.9.3"];
    let raw = parse_lockfile(
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/ts-alias": {
                    "name": "typescript", "version": "5.9.3",
                    "resolved": real["tarball"], "integrity": real["integrity"]
                },
                "node_modules/a/node_modules/typescript": {
                    "version": "5.9.3",
                    "resolved": real["tarball"], "integrity": real["integrity"]
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let preference = lock_preference(&raw).unwrap();
    let ts = &preference[&PackageName::parse("typescript").unwrap()];
    assert_eq!(ts.len(), 1, "one version, listed once");
    assert!(matches!(ts[0].manifest, LockedManifest::Held(_)));
}

#[tokio::test]
async fn an_absent_lock_is_no_preference() {
    let dir = project(&json!({"dependencies": {"minimatch": "^10.2.0"}}));
    let resolution = run_with(dir.path(), &registry(&[minimatch()]), true)
        .await
        .unwrap();
    assert_eq!(
        instance(&resolution, "minimatch@10.2.6").origin,
        Origin::New
    );
}

// --- the root manifest -----------------------------------------------------------

#[test]
fn root_edges_follow_arborists_load_order() {
    let deps = root_dependencies(&json!({
        "peerDependencies": {"p": "^1", "q": "^1", "both": "^1"},
        "peerDependenciesMeta": {"q": {"optional": true}, "ghost": {"optional": true}},
        "dependencies": {"d": "^1", "o": "^1", "both": "^2", "dd": "^1"},
        "optionalDependencies": {"o": "^2"},
        "devDependencies": {"dev": "^1", "dd": "^3"}
    }))
    .unwrap();
    let edges: Vec<(String, DepClass, String)> = deps
        .iter()
        .map(|d| match d {
            fuz_package::Dependency::Edge { name, class, spec } => {
                let spec = match spec {
                    fuz_package::Spec::Range(r) => r.to_string(),
                    other => format!("{other:?}"),
                };
                (name.to_string(), *class, spec)
            }
            fuz_package::Dependency::BadName { raw, .. } => panic!("{raw}"),
        })
        .collect();
    let want = [
        ("both", DepClass::Prod, "^2"),
        ("d", DepClass::Prod, "^1"),
        ("dd", DepClass::Dev, "^3"),
        ("dev", DepClass::Dev, "^1"),
        ("o", DepClass::Optional, "^2"),
        ("p", DepClass::Peer, "^1"),
        ("q", DepClass::OptionalPeer, "^1"),
    ];
    let want: Vec<(String, DepClass, String)> = want
        .iter()
        .map(|(n, c, s)| ((*n).to_string(), *c, (*s).to_string()))
        .collect();
    assert_eq!(edges, want);
}

#[test]
fn root_specs_pass_through_as_their_edge_variants() {
    let deps = root_dependencies(&json!({"dependencies": {
        "Bad Name": "^1", "t": "next", "f": "file:../f", "a": "npm:b@1",
        "loose": "1.2.3beta", "eq": "=1.2.3", "bad": "a b", "n": 7, "x": "v1.2.3"
    }}))
    .unwrap();
    let shapes: BTreeMap<String, String> = deps
        .iter()
        .map(|d| match d {
            fuz_package::Dependency::Edge { name, spec, .. } => (
                name.to_string(),
                match spec {
                    fuz_package::Spec::Range(r) => format!("range {r}"),
                    fuz_package::Spec::Tag { tag } => format!("tag {tag}"),
                    fuz_package::Spec::NotRegistry { spec } => format!("other {spec}"),
                    fuz_package::Spec::Invalid { strictness, .. } => {
                        format!("invalid {strictness:?}")
                    }
                },
            ),
            fuz_package::Dependency::BadName { raw, .. } => (raw.clone(), "bad name".into()),
        })
        .collect();
    assert_eq!(shapes["Bad Name"], "bad name");
    assert_eq!(shapes["t"], "tag next");
    assert_eq!(shapes["f"], "other file:../f");
    assert_eq!(shapes["a"], "other npm:b@1");
    assert_eq!(shapes["loose"], "invalid Stricter");
    assert_eq!(shapes["bad"], "invalid Shared");
    assert_eq!(shapes["n"], "invalid Shared");
    // A version spec is its exact range, as written.
    assert_eq!(shapes["x"], "range v1.2.3");
    assert_eq!(shapes["eq"], "range =1.2.3");
}

#[test]
fn unmodeled_fields_refuse() {
    let err =
        root_dependencies(&json!({"overrides": {"a": "1"}, "workspaces": ["x"]})).unwrap_err();
    assert_eq!(err.kind(), "unmodeled_field");
    assert_eq!(err.exit_code(), 65);
    assert_eq!(
        err.to_string(),
        "package.json declares \"overrides\", which fuzi does not model — remove it, or install with npm\n\
         package.json declares \"workspaces\", which fuzi does not model — remove it, or install with npm"
    );
}

/// npm 12's resolution hooks: `packageExtensions` and `patchedDependencies`
/// in `package.json`, and a root `.npm-extension` file, each a line of one
/// refusal, fields first.
#[test]
fn npm_resolution_hooks_refuse_as_unmodeled() {
    let refusal = |package_json: &str, files: &[&str]| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), package_json).unwrap();
        for file in files {
            std::fs::write(
                dir.path().join(file),
                "export const transformManifest = (p) => p\n",
            )
            .unwrap();
        }
        let err = read_resolve_input(dir.path(), false, None, now()).unwrap_err();
        assert_eq!(err.kind(), "unmodeled_field");
        assert_eq!(err.exit_code(), 65);
        err.to_string()
    };
    // A project fuzi resolved before, as npm 12 resolves it differently.
    assert_eq!(
        refusal(
            r#"{
  "name": "pe",
  "version": "1.0.0",
  "packageExtensions": {"left-pad": {"dependencies": {"x": "1"}}}
}
"#,
            &[]
        ),
        "package.json declares \"packageExtensions\", which fuzi does not model — remove it, or install with npm"
    );
    assert_eq!(
        refusal(
            r#"{"name": "pd", "patchedDependencies": {"left-pad@1.0.0": "patches/x.patch"}}"#,
            &[]
        ),
        "package.json declares \"patchedDependencies\", which fuzi does not model — remove it, or install with npm"
    );
    assert_eq!(
        refusal(r#"{"name": "x"}"#, &[".npm-extension.mjs"]),
        ".npm-extension.mjs at the project root changes how npm resolves, which fuzi does not model — remove it, or install with npm"
    );
    assert_eq!(
        refusal(
            r#"{"overrides": {}, "dependencies": {"a": "1"}}"#,
            &[".npm-extension.cjs", ".npm-extension.mjs"]
        ),
        "package.json declares \"overrides\", which fuzi does not model — remove it, or install with npm\n\
         .npm-extension.mjs at the project root changes how npm resolves, which fuzi does not model — remove it, or install with npm\n\
         .npm-extension.cjs at the project root changes how npm resolves, which fuzi does not model — remove it, or install with npm"
    );
    // A dangling symlink is no file to npm, which reads it and finds none.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), "{}").unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("gone.mjs"),
        dir.path().join(".npm-extension.mjs"),
    )
    .unwrap();
    assert!(read_resolve_input(dir.path(), false, None, now()).is_ok());
    // Another name is not looked for.
    std::fs::remove_file(dir.path().join(".npm-extension.mjs")).unwrap();
    std::fs::write(dir.path().join(".npm-extension.js"), "").unwrap();
    assert!(read_resolve_input(dir.path(), false, None, now()).is_ok());
}

/// A `package.json` that starts with a byte order mark reads as npm reads
/// it, the mark skipped.
#[test]
fn a_manifest_with_a_byte_order_mark_reads() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        "\u{feff}{\"name\": \"bo\", \"dependencies\": {\"a\": \"^1.0.0\"}}",
    )
    .unwrap();
    let manifest = read_root_manifest(dir.path()).unwrap();
    assert_eq!(manifest["name"], json!("bo"));
    let input = read_resolve_input(dir.path(), false, None, now()).unwrap();
    assert_eq!(input.root.len(), 1);
}

#[test]
fn a_missing_or_malformed_manifest_keeps_its_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let err = read_resolve_input(dir.path(), false, None, now()).unwrap_err();
    assert_eq!(err.kind(), "missing_input");
    std::fs::write(dir.path().join("package.json"), b"{").unwrap();
    let err = read_resolve_input(dir.path(), false, None, now()).unwrap_err();
    assert_eq!(err.kind(), "lockfile");
    assert!(
        err.to_string()
            .starts_with("package.json is not valid JSON"),
        "{err}"
    );
}

// --- the "fuz" block -------------------------------------------------------------

fn policy_error(block: &Value) -> String {
    let err = read_policy(Some(block)).unwrap_err();
    assert_eq!(err.kind(), "policy_invalid");
    assert_eq!(err.exit_code(), 65);
    err.to_string()
}

#[test]
fn each_policy_problem_has_its_approved_detail() {
    for (block, want) in [
        (
            json!({"allow_versions": {"minimatch": ["3"]}}),
            "package.json \"fuz\".allow_versions.minimatch is invalid: [\"3\"] names one version; an entry allows two or more",
        ),
        (
            json!({"allow_versions": {"minimatch": ["3", "x"]}}),
            "package.json \"fuz\".allow_versions.minimatch is invalid: \"x\" is neither a line (3, 0.30) nor a version (2.3.2)",
        ),
        (
            json!({"allow_versions": {"fsevents": ["2", "2.3.2"]}}),
            "package.json \"fuz\".allow_versions.fsevents is invalid: \"2.3.2\" falls inside the line \"2\" in the same entry; slots must not overlap",
        ),
        (
            json!({"allow_versions": {"m": ["3", "3"]}}),
            "package.json \"fuz\".allow_versions.m is invalid: \"3\" appears twice",
        ),
        (
            json!({"cooldown": {"days": 1.5}}),
            "package.json \"fuz\".cooldown.days is invalid: days must be a whole number of days, 0 to turn the cooldown off",
        ),
        (
            json!({"cooldown": {"exempt": {"@fuzdev/*": "release_log"}}}),
            "package.json \"fuz\".cooldown.exempt[\"@fuzdev/*\"] is invalid: \"release_log\" is not an evidence level (expected \"name\")",
        ),
        (
            json!({"cooldown": {"exempt": {"not a name": "name"}}}),
            "package.json \"fuz\".cooldown.exempt[\"not a name\"] is invalid: \"not a name\" is neither a package name nor @scope/*",
        ),
        (
            json!({"x": 1}),
            "package.json \"fuz\" is invalid: unknown key \"x\"",
        ),
        (
            json!({"cooldown": {"window": 1}}),
            "package.json \"fuz\".cooldown is invalid: unknown key \"window\"",
        ),
    ] {
        assert_eq!(policy_error(&block), want, "{block}");
    }
    for days in [json!(-1), json!("1"), json!(4_294_967_296_u64), json!(null)] {
        assert!(
            policy_error(&json!({"cooldown": {"days": days}})).contains("whole number"),
            "{days}"
        );
    }
    // Every problem at once, one line each.
    let all = policy_error(&json!({
        "x": 1,
        "allow_versions": {"a": ["1"]},
        "cooldown": {"days": -1, "exempt": {"@s/*": true}}
    }));
    assert_eq!(all.lines().count(), 4, "{all}");
    assert!(all.contains("true is not an evidence level"), "{all}");
}

#[test]
fn a_valid_block_and_the_defaults() {
    let policy = read_policy(Some(&json!({
        "allow_versions": {"minimatch": ["3", "11"], "fsevents": ["2.3.2", "2.3.3"]},
        "cooldown": {"days": 2, "exempt": {"@fuzdev/*": "name", "left-pad": "name"}}
    })))
    .unwrap();
    let name = |n| PackageName::parse(n).unwrap();
    let slots: Vec<String> = policy
        .slots(&name("minimatch"))
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(slots, ["3", "11"]);
    assert_eq!(policy.cooldown().days, 2);
    assert!(policy.cooldown().exempts(&name("@fuzdev/gro")));
    assert!(policy.cooldown().exempts(&name("left-pad")));
    assert!(!policy.cooldown().exempts(&name("@fuzdevx/gro")));
    assert!(!policy.cooldown().exempts(&name("left-pad2")));
    for block in [None, Some(json!({})), Some(json!({"cooldown": {}}))] {
        let policy = read_policy(block.as_ref()).unwrap();
        assert_eq!(policy.cooldown().days, fuz_package::DEFAULT_COOLDOWN_DAYS);
        assert!(policy.cooldown().exempt.is_empty());
        assert!(policy.allowances().is_empty());
    }
    assert_eq!(
        read_policy(Some(&json!({"cooldown": {"days": 0}})))
            .unwrap()
            .cooldown()
            .days,
        0
    );
    assert_eq!(
        read_policy(Some(&json!({"cooldown": {"days": 3.0}})))
            .unwrap()
            .cooldown()
            .days,
        3
    );
}

#[test]
fn name_patterns() {
    let p = |t| NpmNamePattern::parse(t);
    assert_eq!(
        p("@fuzdev/*"),
        Some(NpmNamePattern::Scope("@fuzdev/".into()))
    );
    assert!(matches!(p("left-pad"), Some(NpmNamePattern::Name(_))));
    // `*` is a name npm accepts, so it matches only a package named `*`.
    assert!(matches!(p("*"), Some(NpmNamePattern::Name(_))));
    for bad in ["@/*", "fuzdev/*", "@fuz dev/*", "@a/b/*", "a b"] {
        assert_eq!(p(bad), None, "{bad}");
    }
}

// --- the refusal texts -----------------------------------------------------------

/// Two lines of `m`, and `p` asking for the newer.
fn two_lines() -> Vec<Doc> {
    vec![
        Doc::new("m")
            .unsigned("3.1.0", json!({}))
            .unsigned("10.0.0", json!({}))
            .unsigned("11.2.0", json!({}))
            .latest("11.2.0"),
        Doc::new("p")
            .unsigned("1.0.0", json!({"dependencies": {"m": "^11"}}))
            .latest("1.0.0"),
    ]
}

#[tokio::test]
async fn spec_refusal_texts() {
    let a = Doc::new("a")
        .unsigned("1.0.0", json!({}))
        .unsigned("2.0.0", json!({}))
        .no_integrity("3.0.0")
        .latest("2.0.0");
    for (spec, want, kind) in [
        (
            json!("^4"),
            "a: no published version satisfies ^4 (from package.json); newest is 2.0.0",
            RefusalKind::RangeUnsatisfiable,
        ),
        (
            json!("^3"),
            "a: no published version satisfies ^3 (from package.json); newest is 2.0.0; 1 matching version has no sha512 integrity and can't be installed",
            RefusalKind::RangeUnsatisfiable,
        ),
        (
            json!("^1 ||"),
            "a: fuzi refuses range \"^1 ||\" (from package.json), which npm may accept: it has an empty \"||\" alternative, which npm reads as \"*\" — edit it in package.json",
            RefusalKind::RangeInvalid,
        ),
        (
            json!("^1.0.0\u{a0}"),
            "a: fuzi refuses range \"^1.0.0\\u{a0}\" (from package.json), which npm may accept: it contains a non-ASCII character (U+00A0) — edit it in package.json",
            RefusalKind::RangeInvalid,
        ),
        (
            json!("\u{a0}\u{ff3e}1.0.0"),
            "a: fuzi refuses range \"\\u{a0}\u{ff3e}1.0.0\" (from package.json), which npm may accept: it contains a non-ASCII character (U+00A0) — edit it in package.json",
            RefusalKind::RangeInvalid,
        ),
        (
            json!("^1.2.x.y"),
            "a: range \"^1.2.x.y\" (from package.json) is not a valid semver range: it is not a version, a range, or a valid tag name — edit it in package.json",
            RefusalKind::RangeInvalid,
        ),
        (
            json!("file:../a"),
            "a: \"file:../a\" (from package.json) is not a registry version range; fuzi resolves registry packages only",
            RefusalKind::NonRegistrySpec,
        ),
        (
            json!("next"),
            "a: \"next\" (from package.json) is a dist-tag, which names whatever version the registry points it at; fuzi resolves version ranges only — use a range",
            RefusalKind::TagSpec,
        ),
    ] {
        let u = refused(
            &json!({"dependencies": {"a": spec}}),
            std::slice::from_ref(&a),
        )
        .await;
        assert_eq!(u.to_string(), want, "{spec}");
        assert_eq!(u.refusals_wire()[0].kind, kind);
        assert_eq!(u.refusals_wire()[0].package.as_deref(), Some("a"));
        assert_eq!(u.exit_code(), 65);
    }
    let u = refused(&json!({"dependencies": {"Bad Name": "^1"}}), &[]).await;
    assert_eq!(
        u.to_string(),
        "package.json depends on \"Bad Name\", which is not a valid npm package name: the name has a character other than ASCII letters, digits, and -._~!'()*"
    );
    assert_eq!(u.refusals_wire()[0].kind, RefusalKind::NameInvalid);
    assert_eq!(u.refusals_wire()[0].package, None);
    // A dependency's range names the requirer to upgrade, and npm as the
    // way out where only fuzi refuses it.
    for (spec, want) in [
        (
            "^1 ||",
            "c: fuzi refuses range \"^1 ||\" (from b@1.0.0), which npm may accept: it has an empty \"||\" alternative, which npm reads as \"*\" — upgrade b@1.0.0, or install with npm",
        ),
        (
            "^1.2.x.y",
            "c: range \"^1.2.x.y\" (from b@1.0.0) is not a valid semver range: it is not a version, a range, or a valid tag name — upgrade b@1.0.0",
        ),
    ] {
        let b = Doc::new("b")
            .unsigned("1.0.0", json!({"dependencies": {"c": spec}}))
            .latest("1.0.0");
        let u = refused(&json!({"dependencies": {"b": "^1"}}), &[b]).await;
        assert_eq!(u.to_string(), want);
        assert_eq!(u.refusals_wire()[0].kind, RefusalKind::RangeInvalid);
    }
}

#[tokio::test]
async fn ranges_render_escaped_and_never_vanish() {
    let empty = Doc::new("e").no_integrity("1.0.0").latest("1.0.0");
    let u = refused(&json!({"dependencies": {"e": ""}}), &[empty]).await;
    assert_eq!(
        u.to_string(),
        "e: no published version satisfies \"\" (from package.json); 1 matching version has no sha512 integrity and can't be installed"
    );
    let a = Doc::new("a").unsigned("3.0.0", json!({})).latest("3.0.0");
    let u = refused(&json!({"dependencies": {"a": ">=1.0.0\t<2.0.0"}}), &[a]).await;
    let text = u.to_string();
    assert!(!text.contains('\t'), "{text:?}");
    assert!(text.contains(">=1.0.0\\t<2.0.0"), "{text}");
}

#[tokio::test]
async fn conflict_texts_and_the_combined_block() {
    let u = refused(
        &json!({"dependencies": {"m": "^3", "p": "^1"}}),
        &two_lines(),
    )
    .await;
    assert_eq!(
        u.to_string(),
        "m: requirers need 2 compatibility lines, and package.json allows one:\n  \
         package.json needs ^3 (line 3, newest 3.1.0)\n  \
         p@1.0.0 needs ^11 (line 11, newest 11.2.0)\n\
         Allow both lines in package.json, or upgrade package.json:\n  \
         \"fuz\": { \"allow_versions\": { \"m\": [\"3\", \"11\"] } }"
    );
    assert_eq!(u.refusals_wire()[0].kind, RefusalKind::LineConflict);
    assert_eq!(
        u.allowance_wire(),
        BTreeMap::from([("m".to_string(), vec!["3".to_string(), "11".to_string()])])
    );

    let narrow = json!({
        "dependencies": {"m": "^3", "p": "^1"},
        "fuz": {"allow_versions": {"m": ["3", "10"]}}
    });
    let u = refused(&narrow, &two_lines()).await;
    assert_eq!(
        u.to_string(),
        "m: p@1.0.0 needs ^11, which none of the allowed versions (3, 10) satisfies — widen the entry:\n  \
         \"fuz\": { \"allow_versions\": { \"m\": [\"3\", \"11\"] } }"
    );
    assert_eq!(u.refusals_wire()[0].kind, RefusalKind::AllowanceTooNarrow);

    let fsevents = vec![
        Doc::new("fsevents")
            .unsigned("2.3.2", json!({}))
            .unsigned("2.3.3", json!({}))
            .latest("2.3.3"),
        Doc::new("pw").unsigned(
            "1.0.0",
            json!({"optionalDependencies": {"fsevents": "2.3.2"}}),
        ),
        Doc::new("vite").unsigned(
            "1.0.0",
            json!({"optionalDependencies": {"fsevents": "~2.3.3"}}),
        ),
        Doc::new("a").unsigned("1.0.0", json!({})),
    ];
    // The other refusal first, the conflict and its block last.
    let u = refused(
        &json!({"dependencies": {"pw": "^1", "vite": "^1", "a": "^9"}}),
        &fsevents,
    )
    .await;
    assert_eq!(
        u.to_string(),
        "a: no published version satisfies ^9 (from package.json); newest is 1.0.0\n\
         fsevents: no version in line 2 satisfies every requirer:\n  \
         pw@1.0.0 needs 2.3.2\n  \
         vite@1.0.0 needs ~2.3.3\n\
         — upgrade one of them\n  \
         \"fuz\": { \"allow_versions\": { \"fsevents\": [\"2.3.2\", \"2.3.3\"] } }"
    );
    let kinds: Vec<RefusalKind> = u.refusals_wire().iter().map(|r| r.kind).collect();
    assert_eq!(
        kinds,
        [RefusalKind::RangeUnsatisfiable, RefusalKind::RangeConflict]
    );
}

#[tokio::test]
async fn peer_texts() {
    let mut docs = two_lines();
    docs.push(Doc::new("r").unsigned("1.0.0", json!({"peerDependencies": {"m": "^10"}})));
    let u = refused(&json!({"dependencies": {"m": "^3", "r": "^1"}}), &docs).await;
    assert_eq!(
        u.to_string(),
        "m@3.1.0 does not satisfy r@1.0.0's peer range ^10 (package.json: ^3)"
    );
    assert_eq!(u.refusals_wire()[0].kind, RefusalKind::PeerConflict);

    let allowed = |r: Doc| {
        let mut docs = two_lines();
        docs.push(r);
        docs
    };
    let manifest = json!({
        "dependencies": {"m": "^3", "p": "^1", "r": "^1"},
        "fuz": {"allow_versions": {"m": ["3", "11"]}}
    });
    let required = Doc::new("r").unsigned("1.0.0", json!({"peerDependencies": {"m": ">=3"}}));
    let u = refused(&manifest, &allowed(required)).await;
    assert_eq!(
        u.to_string(),
        "r@1.0.0's peer m >=3 needs the one m, and package.json allows 3, 11; a peer reaches one instance — upgrade the requirers so one version of m serves them all"
    );
    assert_eq!(u.refusals_wire()[0].kind, RefusalKind::PeerNeedsContext);
    let optional = Doc::new("r").unsigned(
        "1.0.0",
        json!({"peerDependencies": {"m": ">=3"}, "peerDependenciesMeta": {"m": {"optional": true}}}),
    );
    let u = refused(&manifest, &allowed(optional)).await;
    assert_eq!(
        u.to_string(),
        "r@1.0.0's optional peer m >=3 matches 2 of the allowed versions (3, 11); a peer reaches one instance — narrow the entry or upgrade r@1.0.0"
    );
}

#[test]
fn the_unsettled_text_and_the_exit_codes() {
    let name = |n| PackageName::parse(n).unwrap();
    let unsettled = |refusals| Unresolvable {
        refused: Refused {
            refusals,
            notes: Vec::new(),
            allowance: BTreeMap::new(),
        },
        allowances: BTreeMap::new(),
        cooldown_days: 1,
    };
    let u = unsettled(vec![ResolveRefusal::Unsettled {
        changing: vec![
            Changing {
                name: name("a"),
                versions: vec![v("1.0.0"), v("2.0.0")],
            },
            Changing {
                name: name("b"),
                versions: vec![v("1.0.0"), v("1.1.0")],
            },
        ],
    }]);
    assert_eq!(
        u.to_string(),
        "resolution does not settle: a and b keep changing each other's version (a@1.0.0 ↔ a@2.0.0) — pin one in package.json"
    );
    assert_eq!(u.refusals_wire()[0].kind, RefusalKind::ResolutionUnsettled);
    assert_eq!(u.exit_code(), 65);
    // Cooldowns that waiting fixes: 75; with anything else beside them, 65.
    let held = |published: Option<SystemTime>| fuz_package::HeldBack {
        version: v("1.0.0"),
        published,
        qualifies_at: published.map(|p| p + std::time::Duration::from_hours(24)),
    };
    let cooldown = |published| ResolveRefusal::Cooldown {
        name: name("a"),
        requirements: Vec::new(),
        held: vec![held(published)],
    };
    assert_eq!(unsettled(vec![cooldown(Some(now()))]).exit_code(), 75);
    assert_eq!(unsettled(vec![cooldown(None)]).exit_code(), 65);
    assert_eq!(
        unsettled(vec![cooldown(Some(now())), cooldown(None)]).exit_code(),
        65
    );
    let err = FuziError::Unresolvable(Box::new(unsettled(vec![cooldown(Some(now()))])));
    assert_eq!((err.kind(), err.exit_code()), ("unresolvable", 75));
}

// --- fix round 1 -----------------------------------------------------------------

/// The full document lagging the abbreviated one (a stale full document
/// during the window): the newest candidate's age is unknown, so the
/// cooldown holds it back rather than the run failing.
#[tokio::test]
async fn a_full_document_lagging_the_abbreviated_holds_the_version_back() {
    let doc = Doc::new("a")
        .unsigned("1.0.0", json!({}))
        .unsigned("1.1.0", json!({}))
        .latest("1.1.0")
        .modified(AN_HOUR_AGO);
    let mut full: Value = serde_json::from_slice(&doc.document(true)).unwrap();
    full["versions"].as_object_mut().unwrap().remove("1.1.0");
    full["time"] = json!({"1.0.0": LONG_AGO});
    let metadata = NpmMetadata::new(
        FixtureMetadata::new()
            .with("a", Doctype::Abbreviated, doc.document(false))
            .with("a", Doctype::Full, full.to_string()),
    );
    let err = run(&json!({"dependencies": {"a": "~1.1.0"}}), &metadata)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "a: a@1.1.0 satisfies ~1.1.0, but the registry gives no publish time for it, so fuzi can't tell its age — exempt a in package.json \"fuz\".cooldown.exempt, or narrow the range"
    );
    // Refetched once before it counts as missing.
    assert_eq!(
        metadata
            .session()
            .source()
            .document_calls("a", Doctype::Full),
        (1, 1)
    );
    // The version the full document has keeps its age.
    let name = PackageName::parse("a").unwrap();
    let cutoff = now() - std::time::Duration::from_hours(24);
    assert_eq!(
        metadata
            .release_age(&name, &v("1.0.0"), cutoff)
            .await
            .unwrap(),
        fuz_package::ReleaseAge::Older
    );
    assert_eq!(
        metadata
            .release_age(&name, &v("1.1.0"), cutoff)
            .await
            .unwrap(),
        fuz_package::ReleaseAge::Unknown
    );
}

#[tokio::test]
async fn a_refused_version_document_falls_back_to_the_full_documents_entry() {
    let metadata = registry(&[rolldown().withhold("1.5.1")]);
    let resolution = run(
        &deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1"})),
        &metadata,
    )
    .await
    .unwrap();
    let platform = &instance(&resolution, "@rolldown/binding-linux-x64-gnu@1.5.1")
        .manifest
        .platform;
    assert_eq!(platform.libc, [PlatformToken::Is(Libc::Glibc)]);
    let source = metadata.session().source();
    assert_eq!(source.version_calls("@rolldown/binding-linux-x64-gnu"), 1);
    assert_eq!(
        source.document_calls("@rolldown/binding-linux-x64-gnu", Doctype::Full),
        (1, 0)
    );
    // The full document's entry is held to the abbreviated integrity too.
    let doc = rolldown().withhold("1.5.1");
    let other =
        signed_data()["@rolldown/binding-linux-x64-gnu"]["versions"]["1.5.0"]["integrity"].clone();
    let mut full: Value = serde_json::from_slice(&doc.document(true)).unwrap();
    full["versions"]["1.5.1"]["dist"]["integrity"] = other;
    let metadata = NpmMetadata::new(
        FixtureMetadata::new()
            .with(&doc.name, Doctype::Abbreviated, doc.document(false))
            .with(&doc.name, Doctype::Full, full.to_string()),
    );
    let err = run(
        &deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1"})),
        &metadata,
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "the registry's metadata for @rolldown/binding-linux-x64-gnu is malformed: the version document's integrity differs from the package document's"
    );
}

/// The shortcut needs a `modified` to answer: without one, the full
/// document's times decide.
#[tokio::test]
async fn an_abbreviated_document_without_modified_takes_the_full_documents_times() {
    let doc = typescript("7.1.2");
    let mut abbreviated: Value = serde_json::from_slice(&doc.document(false)).unwrap();
    abbreviated.as_object_mut().unwrap().remove("modified");
    let metadata = NpmMetadata::new(
        FixtureMetadata::new()
            .with("typescript", Doctype::Abbreviated, abbreviated.to_string())
            .with("typescript", Doctype::Full, doc.document(true)),
    );
    let err = run(
        &json!({"dependencies": {"typescript": "^7.1.0"}}),
        &metadata,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), "unresolvable", "{err}");
    assert_eq!(err.exit_code(), 75);
    assert_eq!(
        metadata
            .session()
            .source()
            .document_calls("typescript", Doctype::Full),
        (1, 0)
    );
}

/// A lock entry that bundles lists the bundled names in its
/// `dependencies`, which would read as registry edges.
#[test]
fn a_bundling_lock_entry_is_no_preference() {
    let real = &signed_data()["typescript"]["versions"]["5.9.3"];
    let raw = parse_lockfile(
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/typescript": {
                    "version": "5.9.3",
                    "resolved": real["tarball"], "integrity": real["integrity"],
                    "dependencies": {"q": "^1"},
                    "bundleDependencies": ["q"]
                },
                "node_modules/typescript/node_modules/q": {
                    "version": "1.0.0", "inBundle": true
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(lock_preference(&raw).unwrap().is_empty());
}

/// With the full document held, a signature by the retired key on a
/// version published after its end refuses as expired.
#[tokio::test]
async fn verify_takes_the_publish_time_from_the_held_full_document() {
    let mut doc = Doc::new("fsevents")
        .signed("2.3.3", json!({}))
        .latest("2.3.3")
        .modified(AN_HOUR_AGO);
    // After the retired key's end, before the cutoff: older, so selected.
    doc.time
        .insert("2.3.3".into(), json!("2025-06-01T00:00:00.000Z"));
    let err = run(
        &json!({"dependencies": {"fsevents": "2.3.3"}}),
        &registry(&[doc]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), "registry_key_expired", "{err}");
}

#[tokio::test]
async fn a_dependencys_dev_dependencies_are_no_edges() {
    let docs = [Doc::new("minimatch")
        .signed(
            "10.2.6",
            json!({"devDependencies": {"not-published": "^1"}}),
        )
        .latest("10.2.6")];
    let metadata = registry(&docs);
    let resolution = run(&deps(json!({"minimatch": "10.2.6"})), &metadata)
        .await
        .unwrap();
    assert!(
        instance(&resolution, "minimatch@10.2.6")
            .manifest
            .deps
            .is_empty()
    );
    assert_eq!(metadata.session().source().calls("not-published"), (0, 0));
}

/// One side with an integrity and the other without differs.
#[tokio::test]
async fn a_version_document_without_integrity_is_malformed() {
    let doc = rolldown();
    let mut own = doc.versions["1.5.1"].clone();
    own["dist"].as_object_mut().unwrap().remove("integrity");
    let err = run(
        &deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1"})),
        &registry(&[doc.own("1.5.1", own)]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), "packument_malformed");
    assert!(
        err.to_string().ends_with(VERSION_INTEGRITY_DIFFERS),
        "{err}"
    );
}

#[test]
fn the_preference_skips_keys_the_installer_refuses() {
    let real = &signed_data()["typescript"]["versions"]["5.9.3"];
    let entry =
        json!({"version": "5.9.3", "resolved": real["tarball"], "integrity": real["integrity"]});
    let raw = parse_lockfile(
        &json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "../../node_modules/up": entry,
                "node_modules/../../evil": entry,
                "packages/a/node_modules/w": entry,
                "node_modules/ok": entry
            }
        })
        .to_string(),
    )
    .unwrap();
    let names: Vec<String> = lock_preference(&raw)
        .unwrap()
        .keys()
        .map(ToString::to_string)
        .collect();
    assert_eq!(names, ["ok"]);
}

#[tokio::test]
async fn cooldown_ranges_print_once_each_in_order() {
    let doc = typescript("7.1.2").modified(AN_HOUR_AGO);
    let docs = [
        doc,
        Doc::new("p").unsigned("1.0.0", json!({"dependencies": {"typescript": "^7"}})),
        Doc::new("q").unsigned("1.0.0", json!({"dependencies": {"typescript": "^7.1.0"}})),
    ];
    let manifest = json!({
        "dependencies": {"typescript": "^7.1.0", "p": "1.0.0", "q": "1.0.0"},
        "fuz": {"cooldown": {"exempt": {"p": "name", "q": "name"}}}
    });
    let u = refused(&manifest, &docs).await;
    assert_eq!(
        u.to_string(),
        "typescript: every version satisfying ^7.1.0, ^7 was published less than 1 day ago; typescript@7.1.2 qualifies at 2026-12-18T21:07:07Z — wait, or exempt typescript in package.json \"fuz\".cooldown.exempt"
    );
}

#[test]
fn a_policy_path_and_detail_are_escaped_once() {
    let err = read_policy(Some(&json!({
        "allow_versions": {"\u{1b}x\ny": ["1"]},
        "cooldown": {"exempt": {"a\tb": "name"}}
    })))
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "package.json \"fuz\".allow_versions[\"\\u{1b}x\\ny\"] is invalid: \"\\u{1b}x\\ny\" is not a package name\n\
         package.json \"fuz\".cooldown.exempt[\"a\\tb\"] is invalid: \"a\\tb\" is neither a package name nor @scope/*"
    );
}

#[test]
fn a_star_exemption_refuses() {
    assert_eq!(
        policy_error(&json!({"cooldown": {"exempt": {"*": "name"}}})),
        "package.json \"fuz\".cooldown.exempt[\"*\"] is invalid: \"*\" exempts only a package named \"*\"; to turn the cooldown off, set days to 0"
    );
}

#[tokio::test]
async fn unusable_versions_are_counted_by_reason() {
    let refused_tarball = |doc: Doc, v: &str| {
        doc.with(v, |m| {
            m["dist"]["tarball"] = json!("http://registry.npmjs.org/a/-/a.tgz");
        })
    };
    let a = Doc::new("a")
        .no_integrity("3.0.0")
        .no_integrity("3.0.1")
        .unsigned("3.1.0", json!({}))
        .unsigned("3.2.0", json!({}))
        .unsigned("3.3.0", json!({}))
        .latest("3.3.0");
    let one_each = refused_tarball(a.clone(), "3.1.0");
    let u = refused(
        &json!({"dependencies": {"a": "^3"}}),
        &[refused_tarball(
            Doc::new("a")
                .no_integrity("3.0.0")
                .unsigned("3.1.0", json!({}))
                .latest("3.1.0"),
            "3.1.0",
        )],
    )
    .await;
    assert_eq!(
        u.to_string(),
        "a: no published version satisfies ^3 (from package.json); 1 matching version has no sha512 integrity and can't be installed; 1 matching version has a tarball URL fuzi refuses"
    );
    let all = refused_tarball(
        refused_tarball(refused_tarball(one_each, "3.2.0"), "3.3.0"),
        "3.1.0",
    );
    let u = refused(&json!({"dependencies": {"a": "^3"}}), &[all]).await;
    assert_eq!(
        u.to_string(),
        "a: no published version satisfies ^3 (from package.json); 2 matching versions have no sha512 integrity and can't be installed; 3 matching versions have a tarball URL fuzi refuses"
    );
}

#[tokio::test]
async fn three_lines_ask_to_allow_all_of_them() {
    let docs = vec![
        Doc::new("m")
            .unsigned("1.0.0", json!({}))
            .unsigned("2.0.0", json!({}))
            .unsigned("3.0.0", json!({}))
            .latest("3.0.0"),
        Doc::new("p").unsigned("1.0.0", json!({"dependencies": {"m": "^2"}})),
        Doc::new("q").unsigned("1.0.0", json!({"dependencies": {"m": "^3"}})),
    ];
    let u = refused(
        &json!({"dependencies": {"m": "^1", "p": "^1", "q": "^1"}}),
        &docs,
    )
    .await;
    assert_eq!(
        u.to_string(),
        "m: requirers need 3 compatibility lines, and package.json allows one:\n  \
         package.json needs ^1 (line 1, newest 1.0.0)\n  \
         p@1.0.0 needs ^2 (line 2, newest 2.0.0)\n  \
         q@1.0.0 needs ^3 (line 3, newest 3.0.0)\n\
         Allow all 3 lines in package.json, or upgrade package.json:\n  \
         \"fuz\": { \"allow_versions\": { \"m\": [\"1\", \"2\", \"3\"] } }"
    );
}

#[tokio::test]
async fn several_conflicts_share_one_introduction_to_the_block() {
    let docs = vec![
        Doc::new("m")
            .unsigned("1.0.0", json!({}))
            .unsigned("2.0.0", json!({}))
            .latest("2.0.0"),
        Doc::new("n")
            .unsigned("1.0.0", json!({}))
            .unsigned("2.0.0", json!({}))
            .latest("2.0.0"),
        Doc::new("p").unsigned("1.0.0", json!({"dependencies": {"m": "^2", "n": "^2"}})),
    ];
    let u = refused(
        &json!({"dependencies": {"m": "^1", "n": "^1", "p": "^1"}}),
        &docs,
    )
    .await;
    assert_eq!(
        u.to_string(),
        "m: requirers need 2 compatibility lines, and package.json allows one:\n  \
         package.json needs ^1 (line 1, newest 1.0.0)\n  \
         p@1.0.0 needs ^2 (line 2, newest 2.0.0)\n\
         Allow both lines in package.json, or upgrade package.json\n\
         n: requirers need 2 compatibility lines, and package.json allows one:\n  \
         package.json needs ^1 (line 1, newest 1.0.0)\n  \
         p@1.0.0 needs ^2 (line 2, newest 2.0.0)\n\
         Allow both lines in package.json, or upgrade package.json\n\
         Allow them in package.json:\n  \
         \"fuz\": { \"allow_versions\": { \"m\": [\"1\", \"2\"], \"n\": [\"1\", \"2\"] } }"
    );
}

#[tokio::test]
async fn a_too_narrow_entry_that_splits_a_line_prints_both_conflicts() {
    let docs = vec![
        Doc::new("m")
            .unsigned("3.0.0", json!({}))
            .unsigned("3.1.0", json!({}))
            .unsigned("10.0.0", json!({}))
            .unsigned("11.2.0", json!({}))
            .latest("11.2.0"),
        Doc::new("p").unsigned("1.0.0", json!({"dependencies": {"m": "^11"}})),
        Doc::new("x").unsigned("1.0.0", json!({"dependencies": {"m": "3.0.0"}})),
    ];
    let manifest = json!({
        "dependencies": {"m": "^3.1.0", "p": "^1", "x": "^1"},
        "fuz": {"allow_versions": {"m": ["3", "10"]}}
    });
    let u = refused(&manifest, &docs).await;
    assert_eq!(
        u.to_string(),
        "m: p@1.0.0 needs ^11, which none of the allowed versions (3, 10) satisfies — widen the entry\n\
         m: no version in line 3 satisfies every requirer:\n  \
         package.json needs ^3.1.0\n  \
         x@1.0.0 needs 3.0.0\n\
         — upgrade one of them\n\
         Allow them in package.json:\n  \
         \"fuz\": { \"allow_versions\": { \"m\": [\"3.0.0\", \"3.1.0\", \"11\"] } }"
    );
    let kinds: Vec<RefusalKind> = u.refusals_wire().iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [RefusalKind::AllowanceTooNarrow]);
}

// --- fix round 2 -----------------------------------------------------------------

/// Offline after an online run that took the full-document fallback: the
/// cache holds both package documents and no per-version one, and the
/// cached full document answers, as it did online.
#[tokio::test]
async fn offline_the_cached_full_document_answers_a_missing_version_document() {
    let dir = tempfile::tempdir().unwrap();
    let cache = MetadataCache::at(dir.path().join("npm-meta"));
    let registry = Registry::npmjs();
    let doc = rolldown();
    let name = PackageName::parse(&doc.name).unwrap();
    cache
        .store(
            &registry,
            &name,
            Doctype::Abbreviated,
            None,
            &doc.document(false),
        )
        .unwrap();
    cache
        .store(&registry, &name, Doctype::Full, None, &doc.document(true))
        .unwrap();
    let metadata = NpmMetadata::new(OfflineMetadata::new(cache.clone()));
    let input = read_resolve_input(
        project(&deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1"}))).path(),
        false,
        None,
        now(),
    )
    .unwrap();
    let resolution = resolve_input(&input, &metadata).await.unwrap();
    assert_eq!(
        instance(&resolution, "@rolldown/binding-linux-x64-gnu@1.5.1")
            .manifest
            .platform
            .libc,
        [PlatformToken::Is(Libc::Glibc)]
    );
    // Held to the same integrity: a cached full document that differs
    // refuses.
    let other =
        signed_data()["@rolldown/binding-linux-x64-gnu"]["versions"]["1.5.0"]["integrity"].clone();
    let mut full: Value = serde_json::from_slice(&doc.document(true)).unwrap();
    full["versions"]["1.5.1"]["dist"]["integrity"] = other;
    cache
        .store(
            &registry,
            &name,
            Doctype::Full,
            None,
            full.to_string().as_bytes(),
        )
        .unwrap();
    let metadata = NpmMetadata::new(OfflineMetadata::new(cache));
    let err = resolve_input(&input, &metadata).await.unwrap_err();
    assert!(
        err.to_string().ends_with(VERSION_INTEGRITY_DIFFERS),
        "{err}"
    );
}

/// A fixture whose per-version endpoint refuses permanently (a 403, a
/// document over the cap).
struct PermanentVersionDocs(FixtureMetadata);

impl PackumentSource for PermanentVersionDocs {
    fn packument(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
        self.0.packument(name, doctype)
    }

    fn refetch(
        &self,
        name: &PackageName,
        doctype: Doctype,
        missing: &str,
    ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
        self.0.refetch(name, doctype, missing)
    }

    fn version_document(
        &self,
        name: &PackageName,
        _version: &NpmVersion,
        _integrity: &str,
    ) -> impl Future<Output = Result<VersionDocument, FuziError>> + Send {
        std::future::ready(Err(FuziError::MetadataFetchPermanent {
            name: name.to_string(),
            reason: "HTTP 403".to_string(),
        }))
    }
}

#[tokio::test]
async fn a_permanently_refused_version_document_falls_back_to_the_full_document() {
    let doc = rolldown();
    let metadata = NpmMetadata::new(PermanentVersionDocs(
        FixtureMetadata::new()
            .with(&doc.name, Doctype::Abbreviated, doc.document(false))
            .with(&doc.name, Doctype::Full, doc.document(true)),
    ));
    let input = read_resolve_input(
        project(&deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1"}))).path(),
        false,
        None,
        now(),
    )
    .unwrap();
    let resolution = resolve_input(&input, &metadata).await.unwrap();
    assert_eq!(
        instance(&resolution, "@rolldown/binding-linux-x64-gnu@1.5.1")
            .manifest
            .platform
            .libc,
        [PlatformToken::Is(Libc::Glibc)]
    );
}

#[tokio::test]
async fn a_memoized_version_document_is_held_to_the_integrity_asked() {
    let doc = rolldown();
    let own = serde_json::to_vec(&doc.versions["1.5.1"]).unwrap();
    let integrity = doc.versions["1.5.1"]["dist"]["integrity"]
        .as_str()
        .unwrap()
        .to_string();
    let session =
        MetadataSession::new(FixtureMetadata::new().with_version_document(&doc.name, "1.5.1", own));
    let name = PackageName::parse(&doc.name).unwrap();
    session
        .version_document(&name, &v("1.5.1"), &integrity)
        .await
        .unwrap();
    let err = session
        .version_document(&name, &v("1.5.1"), STAND_IN_SHA512)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), "packument_malformed", "{err}");
    assert!(
        err.to_string().ends_with(VERSION_INTEGRITY_DIFFERS),
        "{err}"
    );
    assert_eq!(session.source().version_calls(&doc.name), 1);
}

/// Only a version the full document lacks has an unknown age; a malformed
/// full document is its own error.
#[tokio::test]
async fn a_malformed_full_document_is_no_unknown_age() {
    let doc = typescript("7.1.2").modified(AN_HOUR_AGO);
    let metadata = NpmMetadata::new(
        FixtureMetadata::new()
            .with("typescript", Doctype::Abbreviated, doc.document(false))
            .with("typescript", Doctype::Full, "{\"name\": \"typescript\""),
    );
    let err = run(
        &json!({"dependencies": {"typescript": "^7.1.0"}}),
        &metadata,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), "packument_malformed", "{err}");
}

/// Two too-narrow lines in one run: neither keeps its colon, and the shared
/// introduction leads into the block.
#[tokio::test]
async fn two_too_narrow_lines_share_one_introduction_to_the_block() {
    let mut docs = two_lines();
    docs.push(Doc::new("q").unsigned("1.0.0", json!({"dependencies": {"m": "^10"}})));
    let manifest = json!({
        "dependencies": {"m": "^3", "p": "^1", "q": "^1"},
        "fuz": {"allow_versions": {"m": ["3", "9"]}}
    });
    let u = refused(&manifest, &docs).await;
    assert_eq!(
        u.to_string(),
        "m: p@1.0.0 needs ^11, which none of the allowed versions (3, 9) satisfies — widen the entry\n\
         m: q@1.0.0 needs ^10, which none of the allowed versions (3, 9) satisfies — widen the entry\n\
         Allow them in package.json:\n  \
         \"fuz\": { \"allow_versions\": { \"m\": [\"3\", \"10\", \"11\"] } }"
    );
}

/// The newest the text names is usable, so it never contradicts the
/// unusable clause: a refused tarball on the newest version is skipped.
#[tokio::test]
async fn range_unsatisfiable_names_the_newest_usable_version() {
    let a = Doc::new("a")
        .unsigned("1.0.0", json!({}))
        .unsigned("3.0.0", json!({}))
        .with("3.0.0", |m| {
            m["dist"]["tarball"] = json!("http://registry.npmjs.org/a/-/a.tgz");
        })
        .latest("1.0.0");
    let u = refused(&json!({"dependencies": {"a": "^3"}}), &[a]).await;
    assert_eq!(
        u.to_string(),
        "a: no published version satisfies ^3 (from package.json); newest is 1.0.0; 1 matching version has a tarball URL fuzi refuses"
    );
}

/// Catches "offline, a corrupt per-version entry falls back too": the
/// fallback takes only a document never cached; a corrupt one (here, an
/// integrity other than the package document's) refuses offline, since
/// online it heals.
#[tokio::test]
async fn offline_a_corrupt_version_document_is_no_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let cache = MetadataCache::at(dir.path().join("npm-meta"));
    let registry = Registry::npmjs();
    let doc = rolldown();
    let name = PackageName::parse(&doc.name).unwrap();
    cache
        .store(
            &registry,
            &name,
            Doctype::Abbreviated,
            None,
            &doc.document(false),
        )
        .unwrap();
    cache
        .store(&registry, &name, Doctype::Full, None, &doc.document(true))
        .unwrap();
    let mut own = doc.versions["1.5.1"].clone();
    own["dist"]["integrity"] =
        signed_data()["@rolldown/binding-linux-x64-gnu"]["versions"]["1.5.0"]["integrity"].clone();
    cache
        .store_version(
            &registry,
            &name,
            &v("1.5.1"),
            &serde_json::to_vec(&own).unwrap(),
        )
        .unwrap();
    let metadata = NpmMetadata::new(OfflineMetadata::new(cache));
    let input = read_resolve_input(
        project(&deps(json!({"@rolldown/binding-linux-x64-gnu": "1.5.1"}))).path(),
        false,
        None,
        now(),
    )
    .unwrap();
    let err = resolve_input(&input, &metadata).await.unwrap_err();
    assert!(
        matches!(
            err,
            FuziError::OfflineMetadataMiss {
                cause: crate::MetadataMissCause::Corrupt,
                ..
            }
        ),
        "{err:?}"
    );
}
