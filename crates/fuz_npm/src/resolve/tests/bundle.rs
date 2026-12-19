//! Bundled children: read from a bundling package's tarball as its lock is
//! written, kept as npm's fixed point keeps them, refused where fuzi does
//! not model the bundle, carried through `fuzi.lock`, and projected as npm
//! writes them (against npm 12.2.1's own `--package-lock-only` locks for the
//! same trees, `testdata/bundled/`).

use fuz_package::test_support::{gz_tar, reg};
use fuz_package::{FixtureSource, NpmCache, PackageError, derive_graph, place};

use super::*;
use crate::resolve::package_lock::project_package_lock;
use crate::resolve::{
    BundleProblem, FuziLock, read_bundles, read_policy, render_bundle_problems, write_fuzi_lock,
};

const REGISTRY: &str = "https://registry.npmjs.org";

/// `name`'s tarball URL at `version`, as the registry spells it.
fn tarball_url(name: &str, version: &str) -> String {
    let base = name.rsplit('/').next().unwrap();
    format!("{REGISTRY}/{name}/-/{base}-{version}.tgz")
}

/// A tarball of `files` (path under the package → text) beside a
/// `package.json`.
fn tarball(files: &[(&str, &str)]) -> Vec<u8> {
    let paths: Vec<String> = files.iter().map(|(p, _)| format!("package/{p}")).collect();
    let mut entries = vec![reg("package/package.json", 0o644, b"{}")];
    for ((_, text), path) in files.iter().zip(&paths) {
        entries.push(reg(path, 0o644, text.as_bytes()));
    }
    gz_tar(&entries)
}

/// The sha512 SRI of `bytes`.
fn sri(bytes: &[u8]) -> String {
    fuz_crypto::ContentHash::sha512(bytes).to_sri()
}

/// One project: its `package.json`, the `fuzi.lock` that pins its graph
/// with no `bundled` read yet, and the tarballs the bundling packages are
/// fetched from.
struct Tree {
    package_json: Value,
    lock: Value,
    source: FixtureSource,
    /// Each bundling package's tarball integrity, by `name@version`.
    integrities: BTreeMap<String, String>,
}

impl Tree {
    fn new(package_json: Value) -> Self {
        let mut root = Map::new();
        for field in ["dependencies", "optionalDependencies", "devDependencies"] {
            if let Some(map) = package_json.get(field) {
                let key = match field {
                    "dependencies" => "dependencies",
                    "optionalDependencies" => "optional_dependencies",
                    _ => "dev_dependencies",
                };
                root.insert(key.to_string(), map.clone());
            }
        }
        Self {
            package_json,
            lock: json!({"fuzi_lock_version": 1, "packages": {}, "root": root}),
            source: FixtureSource::new(),
            integrities: BTreeMap::new(),
        }
    }

    /// A registry package (never fetched): `integrity` as npm's lock has it.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the tests pass `json!` values inline"
    )]
    fn package(mut self, id: &str, integrity: &str, fields: Value) -> Self {
        let at = id.rfind('@').unwrap();
        let mut entry = json!({
            "source": "npm",
            "resolved": tarball_url(&id[..at], &id[at + 1..]),
            "integrity": integrity,
        });
        for (k, v) in fields.as_object().unwrap() {
            entry[k] = v.clone();
        }
        self.lock["packages"][id] = entry;
        self
    }

    /// A bundling package whose tarball carries `files`.
    fn bundling(mut self, id: &str, fields: Value, files: &[(&str, &str)]) -> Self {
        let at = id.rfind('@').unwrap();
        let bytes = tarball(files);
        let integrity = sri(&bytes);
        self.source = self
            .source
            .with(tarball_url(&id[..at], &id[at + 1..]), bytes);
        self.integrities.insert(id.to_string(), integrity.clone());
        self.package(id, &integrity, fields)
    }
}

/// The graph `tree`'s lock pins, with its bundles read through `source`
/// into a fresh cache (or offline, `None`).
async fn read_tree(tree: &Tree, online: bool) -> Result<NpmResolution, FuziError> {
    let lock = FuziLock::read(&serde_json::to_vec(&tree.lock).unwrap())?;
    let mut resolution = derive_graph(&lock).unwrap();
    let placed = place(&resolution);
    let hold = tempfile::tempdir().unwrap();
    let cache = NpmCache::open(hold.path().join("npm")).unwrap();
    let source = online.then_some(&tree.source);
    read_bundles(&mut resolution, &placed, &cache, source).await?;
    Ok(resolution)
}

/// The problems a refused read found.
async fn problems(tree: &Tree) -> Vec<BundleProblem> {
    match read_tree(tree, true).await {
        Err(FuziError::BundleUnmodeled { problems }) => problems,
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("read"),
    }
}

/// `resolution`'s `fuzi.lock`, read back, and the projection of the graph
/// the lock derives: the bytes `--write-lock` and `--write-package-lock`
/// write.
fn written(resolution: &NpmResolution, tree: &Tree) -> (FuziLock, String) {
    let policy = read_policy(None).unwrap();
    let lock = write_fuzi_lock(resolution, &tree.package_json, &policy).unwrap();
    let bytes = lock.to_bytes();
    let read = FuziLock::read(&bytes).unwrap();
    assert_eq!(read, lock);
    assert_eq!(read.to_bytes(), bytes);
    let derived = derive_graph(&read).unwrap();
    assert!(fuz_package::graph_differences(resolution, &derived).is_empty());
    let package_json = serde_json::to_vec_pretty(&tree.package_json).unwrap();
    let projected =
        project_package_lock(&derived, &place(&derived), &package_json, "proj").unwrap();
    let again =
        project_package_lock(resolution, &place(resolution), &package_json, "proj").unwrap();
    assert_eq!(projected, again);
    (read, String::from_utf8(projected).unwrap())
}

/// npm's own lock for the tree (`testdata/bundled/<name>.json`), each
/// bundling package's integrity this test's tarball's.
fn npm_lock(name: &str, tree: &Tree, npm_integrities: &[(&str, &str)]) -> String {
    let mut text = match name {
        "a" => include_str!("../testdata/bundled/a.json"),
        "b" => include_str!("../testdata/bundled/b.json"),
        "c" => include_str!("../testdata/bundled/c.json"),
        "d" => include_str!("../testdata/bundled/d.json"),
        _ => unreachable!(),
    }
    .to_string();
    for (id, npm) in npm_integrities {
        text = text.replace(npm, &tree.integrities[*id]);
    }
    text
}

// --- the fixtures, the trees npm locked for `testdata/bundled/` -------------

const ZETA: &str = r#"{"name":"zeta","version":"1.0.0","license":{"type":"MIT","url":"https://x.example/l"},
    "funding":"https://fund.example/zeta","bin":{"zt":"./bin/z.js"},"engines":{"node":">=18"},
    "scripts":{"postinstall":"node x.js","test":"x"},"dependencies":{"alpha":"^2.0.0"},
    "_resolved":"https://registry.npmjs.org/zeta/-/zeta-1.0.0.tgz","_integrity":"sha512-AAAA"}"#;

const ALPHA: &str = r#"{"name":"alpha","version":"2.0.0","license":"ISC",
    "funding":[{"url":"https://a.example"},"https://b.example"]}"#;

/// (a): a flat bundle in declared order (`zeta`, `alpha`), beside a
/// registry dependency; `zeta`'s `license` object, string `funding`, `bin`,
/// install script, and the `_resolved` / `_integrity` npm's loader strips.
fn flat() -> Tree {
    Tree::new(json!({"name": "pa", "version": "0.0.0", "dependencies": {"fa": "^1.0.0"}}))
        .package(
            "reg@1.0.0",
            "sha512-arP7Hc8Lhmk8Mx+grSuNnYJLilRSHAjStoLwsATyC7zLAYt667j9w8R1hO9Pq0eBPsiQhnjHU+fvCSR+T267Bw==",
            json!({}),
        )
        .bundling(
            "fa@1.0.0",
            json!({
                "dependencies": {"zeta": "^1.0.0", "alpha": "^2.0.0", "reg": "^1.0.0"},
                "bundle_dependencies": ["zeta", "alpha"],
            }),
            &[
                ("node_modules/zeta/package.json", ZETA),
                ("node_modules/zeta/bin/z.js", "#!/usr/bin/env node\n"),
                ("node_modules/alpha/package.json", ALPHA),
                ("node_modules/.bin/zt", "#!/bin/sh\n"),
                ("README.md", "fa\n"),
            ],
        )
}

/// (b): nested and scoped children, a child only a child depends on (`w`,
/// whose `package.json` names it otherwise), an optional child off every
/// platform but darwin, and an optional peer inside the bundle.
fn nested() -> Tree {
    Tree::new(json!({"name": "pb", "version": "0.0.0", "dependencies": {"fb": "^1.0.0"}}))
        .bundling(
            "fb@1.0.0",
            json!({
                "dependencies": {"p": "^1.0.0", "@s/r": "^1.0.0"},
                "bundle_dependencies": ["p", "@s/r"],
            }),
            &[
                (
                    "node_modules/p/package.json",
                    r#"{"name":"p","version":"1.0.0","dependencies":{"q":"^2.0.0","w":"^1.0.0"},"optionalDependencies":{"opt":"^1.0.0"}}"#,
                ),
                (
                    "node_modules/p/node_modules/q/package.json",
                    r#"{"name":"q","version":"2.0.0","license":"MIT"}"#,
                ),
                (
                    "node_modules/opt/package.json",
                    r#"{"name":"opt","version":"1.0.0","os":["darwin"]}"#,
                ),
                (
                    "node_modules/q/package.json",
                    r#"{"name":"q","version":"1.0.0","peerDependencies":{"p":"*"},"peerDependenciesMeta":{"p":{"optional":true}}}"#,
                ),
                (
                    "node_modules/@s/r/package.json",
                    r#"{"name":"@s/r","version":"1.0.0","dependencies":{"q":"^1.0.0"},"deprecated":"old"}"#,
                ),
                (
                    "node_modules/w/package.json",
                    r#"{"name":"w-real","version":"1.0.0","libc":["glibc"],"cpu":["x64"]}"#,
                ),
            ],
        )
}

/// (c): `bundleDependencies: true` (`m`, `k`, in the document's order) on a
/// dev dependency.
fn all_bundled() -> Tree {
    Tree::new(json!({"name": "pc", "version": "0.0.0", "devDependencies": {"fc": "^1.0.0"}}))
        .bundling(
            "fc@1.0.0",
            json!({
                "dependencies": {"m": "^1.0.0", "k": "^1.0.0"},
                "bundle_dependencies": ["m", "k"],
            }),
            &[
                (
                    "node_modules/m/package.json",
                    r#"{"name":"m","version":"1.0.0"}"#,
                ),
                (
                    "node_modules/k/package.json",
                    r#"{"name":"k","version":"1.0.0"}"#,
                ),
            ],
        )
}

/// (d): the tailwind 4 shape, an optional bundling package off most
/// platforms.
fn wasi() -> Tree {
    Tree::new(json!({"name": "pd", "version": "0.0.0", "dependencies": {"@t/oxide": "^4.0.0"}}))
        .package(
            "@t/oxide@4.0.0",
            "sha512-n5D7qhXZ4rU2tX+h3UrrExfRXUCcYfPFZsgP7Ls4N2ZabgdP927f4MI4eaG46r7IIwyHvERcZ1Cx9f/rDdwRZA==",
            json!({"optional_dependencies": {"@t/oxide-wasm32-wasi": "4.0.0", "@t/oxide-linux-x64-gnu": "4.0.0"}}),
        )
        .package(
            "@t/oxide-linux-x64-gnu@4.0.0",
            "sha512-iW7+ksAIuL+ZkcGDwt6RK95XmMnmPtiMKdAigHXWjzHUjt5DNWyGIZ/4Egbx414swOy/gpcUJjlNezUimuWeqA==",
            json!({"os": ["linux"], "cpu": ["x64"], "libc": ["glibc"]}),
        )
        .bundling(
            "@t/oxide-wasm32-wasi@4.0.0",
            json!({
                "cpu": ["wasm32"],
                "dependencies": {"@n/rt": "^0.2.0", "tslib": "^2.4.0"},
                "bundle_dependencies": ["@n/rt", "tslib"],
                "engines": {"node": ">=14.0.0"},
            }),
            &[
                (
                    "node_modules/@n/rt/package.json",
                    r#"{"name":"@n/rt","version":"0.2.12","license":"MIT","dependencies":{"tslib":"^2.4.0"}}"#,
                ),
                (
                    "node_modules/tslib/package.json",
                    r#"{"name":"tslib","version":"2.8.1","license":"0BSD"}"#,
                ),
            ],
        )
}

// --- the tests --------------------------------------------------------------

/// Each tree's projection is npm 12.2.1's own lock for it, byte for byte
/// (a registry package's `license` aside, which the projection leaves out
/// by ruling): the bundling entry's `bundleDependencies` in declared order,
/// each kept child `inBundle` with npm's flags and its `package.json`'s
/// fields as npm's loader normalizes them, a carried `.bin` and a file
/// outside `node_modules` read past, and no `resolved` or `integrity` on a
/// child.
#[tokio::test]
async fn bundled_trees_project_as_npm_writes_them() {
    let npm_a = "sha512-BDUiWpeVBk+Z3XsDavczOzSfdlqaspIKxLXyj4lzf1crh5+JGoYGqpDr1/QM/OSVfD+75q3v5UYL8txZaCFf2w==";
    let npm_b = "sha512-57Ipqbc4Bsj3xgLe0HfYxJE221thXJ+bhsujGlvuPNORiua+BJgOHJLodQqKllQyf86qicsNl6OvO1wuMM8M+g==";
    let npm_c = "sha512-CZ79FrpHtbJQ/Odqhk0kIH0E/GEnKOnfjM0a/tgVDlwyzA6P9jC3IW4QucCUOobb6nITM1hOcuT4+DJV3A74ng==";
    let npm_d = "sha512-TbBoiXOiv1nYut+gYxEn4uq/OvMgX6dt2KetEmgbr3nV7EnR449ONT7IUtqnHXBMNHkfGGxbnKUXkv28wUZ+7w==";
    for (name, tree, ids) in [
        ("a", flat(), [("fa@1.0.0", npm_a)]),
        ("b", nested(), [("fb@1.0.0", npm_b)]),
        ("c", all_bundled(), [("fc@1.0.0", npm_c)]),
        ("d", wasi(), [("@t/oxide-wasm32-wasi@4.0.0", npm_d)]),
    ] {
        let resolution = read_tree(&tree, true).await.unwrap();
        let (_, projected) = written(&resolution, &tree);
        let mut npm = npm_lock(name, &tree, &ids);
        if name == "a" {
            npm = npm.replace("T267Bw==\",\n      \"license\": \"MIT\"\n", "T267Bw==\"\n");
        }
        assert_eq!(projected, npm, "{name}");
    }
}

/// `fuzi.lock` keeps the declared order of `bundle_dependencies` and each
/// child as its `package.json` declares it, `license` and `funding` raw (the
/// projection reduces them); a re-read lock carries them, so a resolve that
/// keeps the version reads no tarball.
#[tokio::test]
async fn the_lock_keeps_the_children_as_declared() {
    let tree = flat();
    let resolution = read_tree(&tree, true).await.unwrap();
    let (lock, _) = written(&resolution, &tree);
    let text = String::from_utf8(lock.to_bytes()).unwrap();
    let written: Value = serde_json::from_str(&text).unwrap();
    let fa = &written["packages"]["fa@1.0.0"];
    assert_eq!(fa["bundle_dependencies"], json!(["zeta", "alpha"]));
    assert_eq!(
        fa["bundled"]["node_modules/zeta"],
        json!({
            "version": "1.0.0",
            "license": {"type": "MIT", "url": "https://x.example/l"},
            "funding": "https://fund.example/zeta",
            "dependencies": {"alpha": "^2.0.0"},
            "engines": {"node": ">=18"},
            "bin": {"zt": "bin/z.js"},
            "has_install_script": true,
        })
    );
    assert_eq!(
        fa["bundled"]["node_modules/alpha"]["funding"],
        json!([{"url": "https://a.example"}, "https://b.example"])
    );
    // Kept from the lock, the children come with it: nothing to fetch.
    let mut again = derive_graph(&lock).unwrap();
    let hold = tempfile::tempdir().unwrap();
    let cache = NpmCache::open(hold.path().join("npm")).unwrap();
    let tree_placed = place(&again);
    read_bundles(&mut again, &tree_placed, &cache, None::<&FixtureSource>)
        .await
        .unwrap();
    assert!(!hold.path().join("npm").read_dir().unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("sha512-")
    }));
}

/// A bundle read that keeps nothing (fixture h: the bundled name only a dev
/// dependency names, which a registry package's lock never follows) is
/// read, not unread: `fuzi.lock` writes `bundled: {}`, a re-read lock needs
/// no tarball, and the projection is npm's fixed point, the bundling entry
/// with no children.
#[tokio::test]
async fn a_bundle_read_that_keeps_nothing_is_read() {
    let tree =
        Tree::new(json!({"name": "ph", "version": "0.0.0", "dependencies": {"fh": "^1.0.0"}}))
            .package("reg@1.0.0", STAND_IN_SHA512, json!({}))
            .bundling(
                "fh@1.0.0",
                json!({"dependencies": {"reg": "^1.0.0"}, "bundle_dependencies": ["x"]}),
                &[(
                    "node_modules/x/package.json",
                    r#"{"name":"x","version":"1.0.0"}"#,
                )],
            );
    let resolution = read_tree(&tree, true).await.unwrap();
    let (lock, projected) = written(&resolution, &tree);
    let text: Value = serde_json::from_slice(&lock.to_bytes()).unwrap();
    assert_eq!(text["packages"]["fh@1.0.0"]["bundled"], json!({}));
    let projected: Value = serde_json::from_str(&projected).unwrap();
    let packages = projected["packages"].as_object().unwrap();
    assert_eq!(
        packages["node_modules/fh"]["bundleDependencies"],
        json!(["x"])
    );
    assert!(
        !packages
            .keys()
            .any(|k| k.starts_with("node_modules/fh/node_modules/"))
    );
    // Offline with an empty cache: only an unread bundle would fetch.
    let mut again = derive_graph(&lock).unwrap();
    let hold = tempfile::tempdir().unwrap();
    let cache = NpmCache::open(hold.path().join("npm")).unwrap();
    let placed = place(&again);
    read_bundles(&mut again, &placed, &cache, None::<&FixtureSource>)
        .await
        .unwrap();
    // Without `bundled`, the same lock is unread, and offline it misses.
    let mut seed = tree.lock.clone();
    seed["packages"]["fh@1.0.0"]
        .as_object_mut()
        .unwrap()
        .remove("bundled");
    let mut unread =
        derive_graph(&FuziLock::read(&serde_json::to_vec(&seed).unwrap()).unwrap()).unwrap();
    assert!(matches!(
        read_bundles(&mut unread, &placed, &cache, None::<&FixtureSource>).await,
        Err(FuziError::Package(PackageError::OfflineCacheMiss { .. }))
    ));
}

/// A carried folder nothing in the bundle reaches, or only an optional peer
/// does (fixtures f and i), is left out, as npm's second run leaves it.
#[tokio::test]
async fn a_carried_package_nothing_reaches_is_left_out() {
    let tree = Tree::new(json!({"dependencies": {"ff": "^1.0.0"}})).bundling(
        "ff@1.0.0",
        json!({"dependencies": {"a1": "^1.0.0"}, "bundle_dependencies": ["a1"]}),
        &[
            (
                "node_modules/a1/package.json",
                r#"{"name":"a1","version":"1.0.0","peerDependencies":{"hp":"*"},"peerDependenciesMeta":{"hp":{"optional":true}}}"#,
            ),
            (
                "node_modules/hp/package.json",
                r#"{"name":"hp","version":"1.0.0"}"#,
            ),
            (
                "node_modules/stray/package.json",
                r#"{"name":"stray","version":"1.0.0"}"#,
            ),
            (
                "node_modules/a1/node_modules/deep/package.json",
                r#"{"version":"1.0.0"}"#,
            ),
        ],
    );
    let resolution = read_tree(&tree, true).await.unwrap();
    let id = resolution
        .instances
        .keys()
        .find(|id| id.name.as_str() == "ff")
        .unwrap();
    assert_eq!(
        resolution.instances[id]
            .manifest
            .extra
            .bundled_children
            .as_ref()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        ["node_modules/a1"]
    );
}

/// What fuzi does not model refuses, every problem of the bundle at once,
/// one line each.
#[tokio::test]
async fn bundles_fuzi_does_not_model_refuse() {
    // (e): a bundled child's dependency the bundle does not carry; (g): a
    // bundled name the tarball lacks; a carried copy of an unbundled
    // dependency.
    let tree = Tree::new(json!({"dependencies": {"fe": "^1.0.0", "out": "^1.0.0"}}))
        .package("out@1.0.0", STAND_IN_SHA512, json!({}))
        .package("reg@1.0.0", STAND_IN_SHA512, json!({}))
        .bundling(
            "fe@1.0.0",
            json!({
                "dependencies": {"in": "^1.0.0", "gone": "^1.0.0", "reg": "^1.0.0"},
                "bundle_dependencies": ["in", "gone"],
            }),
            &[
                (
                    "node_modules/in/package.json",
                    r#"{"name":"in","version":"1.0.0","dependencies":{"out":"^1.0.0"}}"#,
                ),
                (
                    "node_modules/reg/package.json",
                    r#"{"name":"reg","version":"1.0.0"}"#,
                ),
            ],
        );
    let Err(error) = read_tree(&tree, true).await else {
        panic!("read")
    };
    assert_eq!(error.exit_code(), 65);
    assert_eq!(error.kind(), "bundle_unmodeled");
    assert_eq!(
        error.to_string(),
        "fuzi does not model how these packages bundle their dependencies (bundleDependencies):\n  \
         fe@1.0.0: bundleDependencies names gone, which its tarball does not carry\n  \
         fe@1.0.0: node_modules/in depends on out ^1.0.0, which the bundle does not carry (npm installs it from the registry, outside the bundle, on its next run)\n  \
         fe@1.0.0: its tarball carries node_modules/reg, a dependency it does not bundle (npm takes the carried copy over the registry's)"
    );
}

/// A kept child's `package.json` fuzi does not read or model refuses, one
/// line each; a path the key gate refuses too.
#[tokio::test]
async fn a_child_manifest_fuzi_does_not_model_refuses() {
    let children = [
        ("a", r#"{"version":"1.0.0","bundleDependencies":["x"]}"#),
        ("b", r#"{"version":"1.0.0","directories":{"bin":"./bin"}}"#),
        ("c", r#"{"version":"1.0.0","workspaces":["p"]}"#),
        ("d", r#"{"version":"01.0.0"}"#),
        ("e", r#"{"name":"e"}"#),
        ("f", r"[1]"),
        ("g", r#"{"version":"1.0.0","dependencies":{"x":1}}"#),
        ("h", r#"{"version":"1.0.0","deprecated":5}"#),
        ("x y", r#"{"version":"1.0.0"}"#),
    ];
    let names: Vec<&str> = children.iter().map(|(n, _)| *n).collect();
    let paths: Vec<String> = names
        .iter()
        .map(|n| format!("node_modules/{n}/package.json"))
        .collect();
    let files: Vec<(&str, &str)> = paths
        .iter()
        .zip(children)
        .map(|(p, (_, text))| (p.as_str(), text))
        .collect();
    let deps: Map<String, Value> = names
        .iter()
        .map(|n| ((*n).to_string(), json!("1")))
        .collect();
    let tree = Tree::new(json!({"dependencies": {"fx": "^1.0.0"}})).bundling(
        "fx@1.0.0",
        json!({"dependencies": deps, "bundle_dependencies": names}),
        &files,
    );
    let lines: Vec<String> = problems(&tree)
        .await
        .iter()
        .map(render_bundle_problems_line)
        .collect();
    assert_eq!(
        lines,
        [
            "node_modules/a declares \"bundleDependencies\", which fuzi does not model",
            "node_modules/b declares \"directories.bin\", which fuzi does not model",
            "node_modules/c declares \"workspaces\", which fuzi does not model",
            "node_modules/d/package.json has version \"01.0.0\": it needs npm's loose parsing (npm reads it as \"1.0.0\")",
            "node_modules/e/package.json has no version",
            "node_modules/f/package.json is not a JSON object",
            "node_modules/g/package.json has a dependencies spec that is not a string",
            "node_modules/h/package.json has a deprecated that is not a string or true",
            "node_modules/x y is not a path fuzi installs: node_modules path has a character npm package names cannot contain (node_modules/x y)",
        ]
    );
}

/// One problem's line, less its package.
fn render_bundle_problems_line(problem: &BundleProblem) -> String {
    let text = render_bundle_problems(std::slice::from_ref(problem));
    let line = text.lines().nth(1).unwrap().trim_start();
    line.split_once(": ").unwrap().1.to_string()
}

/// The tarball comes through the fetch phase: offline it is the cache's or
/// an offline miss naming the package's path; bytes that don't match the
/// lock's integrity are the integrity alarm, never read.
#[tokio::test]
async fn the_tarball_comes_through_the_fetch_phase() {
    let tree = wasi();
    match read_tree(&tree, false).await {
        Err(FuziError::Package(PackageError::OfflineCacheMiss { packages })) => {
            assert_eq!(packages, ["node_modules/@t/oxide-wasm32-wasi"]);
        }
        other => panic!("{other:?}"),
    }
    let mut tampered = wasi();
    tampered.source = FixtureSource::new().with(
        tarball_url("@t/oxide-wasm32-wasi", "4.0.0"),
        tarball(&[("node_modules/tslib/package.json", r#"{"version":"6.6.6"}"#)]),
    );
    match read_tree(&tampered, true).await {
        Err(FuziError::Package(PackageError::IntegrityMismatch { mismatches: items })) => {
            assert_eq!(items[0].package, "node_modules/@t/oxide-wasm32-wasi");
        }
        other => panic!("{other:?}"),
    }
}
