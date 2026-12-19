//! `fuzi.lock` end to end: the npm arm's schema and its refusals, the
//! derivation's violations, the staleness guard, and the round trip
//! (resolve → write → read → resolve with the lock as the preference)
//! over random fixture registries.

use std::collections::BTreeSet;

use fuz_package::{
    Cpu, GraphDrift, InstanceId, Libc, LockReadError, Os, Platform, check_stale, derive_graph,
    graph_differences, resolve,
};

use super::*;
use crate::resolve::manifest::meta_marks_optional;

// --- fixtures ---------------------------------------------------------------

/// An entry with the fields every npm entry needs, `fields` over them.
fn entry(name: &str, version: &str, fields: &Value) -> Value {
    let mut out = json!({
        "source": "npm",
        "resolved": format!("https://registry.npmjs.org/{name}/-/x-{version}.tgz"),
        "integrity": STAND_IN_SHA512,
    });
    for (k, v) in fields.as_object().unwrap() {
        out[k] = v.clone();
    }
    out
}

/// A lock of `packages` (`name@version` → extra fields) and `root`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the tests pass `json!` values inline"
)]
fn lock_json(packages: &[(&str, Value)], root: Value) -> Value {
    let mut map = Map::new();
    for (key, fields) in packages {
        let at = key.rfind('@').unwrap();
        map.insert(
            (*key).to_string(),
            entry(&key[..at], &key[at + 1..], fields),
        );
    }
    json!({ "fuzi_lock_version": 1, "packages": map, "root": root })
}

fn read(lock: &Value) -> Result<FuziLock, LockReadError> {
    FuziLock::read(&serde_json::to_vec_pretty(lock).unwrap())
}

/// The reader's refusal of `bytes`, as it prints.
fn refusal_of(bytes: &[u8]) -> String {
    match FuziLock::read(bytes) {
        Ok(_) => panic!("read: {}", String::from_utf8_lossy(bytes)),
        Err(e) => e.to_string(),
    }
}

fn refusal(lock: &Value) -> String {
    refusal_of(&serde_json::to_vec_pretty(lock).unwrap())
}

/// The derivation's violations, as lines.
fn violations(lock: &Value) -> Vec<String> {
    let lock = read(lock).unwrap();
    match derive_graph(&lock) {
        Ok(_) => Vec::new(),
        Err(drift) => drift
            .violations
            .iter()
            .map(|v| v.line("fuzi", "package.json"))
            .collect(),
    }
}

/// A small valid lock: the root needs `a ^1` and `m ^3`; `a` needs `m ^3`.
fn small() -> Value {
    lock_json(
        &[
            ("a@1.0.0", json!({"dependencies": {"m": "^3.0.0"}})),
            ("m@3.1.0", json!({})),
        ],
        json!({"dependencies": {"a": "^1.0.0", "m": "^3.0.0"}}),
    )
}

// --- the reader's schema refusals --------------------------------------------

#[test]
fn a_small_lock_reads_and_writes_itself() {
    let lock = read(&small()).unwrap();
    let bytes = lock.to_bytes();
    let again = FuziLock::read(&bytes).unwrap();
    assert_eq!(again, lock);
    assert_eq!(again.to_bytes(), bytes);
    assert!(derive_graph(&lock).is_ok());
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("{\n  \"fuzi_lock_version\": 1,\n  \"packages\": {\n"));
    assert!(text.ends_with("  }\n}\n"), "{text}");
}

#[test]
fn text_refusals() {
    assert_eq!(
        refusal_of(b"{\"fuzi_lock_version\": 1,"),
        "fuzi.lock is not valid JSON: EOF while parsing a value at line 1 column 24"
    );
    let bom = [
        b"\xef\xbb\xbf".as_slice(),
        &serde_json::to_vec(&small()).unwrap(),
    ]
    .concat();
    assert!(
        refusal_of(&bom).starts_with("fuzi.lock is not valid JSON: "),
        "a BOM fails the parse"
    );
    let conflicted = b"{\n<<<<<<< HEAD\n  \"fuzi_lock_version\": 1\n=======\n>>>>>>> theirs\n}\n";
    assert_eq!(
        refusal_of(conflicted),
        "fuzi.lock holds merge conflict markers — resolve the conflict in fuzi.lock, then run fuzi again"
    );
    assert_eq!(refusal_of(b"[]"), "fuzi.lock is not a JSON object");
    assert_eq!(
        refusal(&json!({"packages": {}, "root": {}})),
        "fuzi.lock has no fuzi_lock_version, so it is not a fuzi.lock"
    );
}

#[test]
fn the_version_is_read_first() {
    // A newer lock says so, though it holds a key this fuzi doesn't know.
    assert_eq!(
        refusal(&json!({"fuzi_lock_version": 2, "packages": {}, "root": {}, "later": 1})),
        "fuzi.lock is version 2; this fuzi reads version 1 — upgrade fuzi"
    );
    for (raw, text) in [
        (json!("1"), "\"1\""),
        (json!(0), "0"),
        (json!(1.5), "1.5"),
        (json!(-1), "-1"),
        (json!(null), "null"),
    ] {
        assert_eq!(
            refusal(&json!({"fuzi_lock_version": raw, "packages": {}, "root": {}})),
            format!("fuzi.lock's fuzi_lock_version is {text}, which is no version (expected 1)")
        );
    }
}

/// Replace `small()`'s value at `path` (top-level key, then nested keys)
/// with `value`, and read the result.
fn small_with(path: &[&str], value: Value) -> String {
    let mut lock = small();
    let mut at = &mut lock;
    for key in &path[..path.len() - 1] {
        at = &mut at[*key];
    }
    at[path[path.len() - 1]] = value;
    refusal(&lock)
}

#[test]
fn unknown_and_duplicate_keys_refuse() {
    assert_eq!(
        small_with(&["extra"], json!(1)),
        "fuzi.lock is invalid at extra: unknown key \"extra\""
    );
    assert_eq!(
        small_with(&["packages", "a@1.0.0", "license"], json!("MIT")),
        "fuzi.lock is invalid at packages[\"a@1.0.0\"].license: unknown key \"license\""
    );
    assert_eq!(
        small_with(&["root", "name"], json!("demo")),
        "fuzi.lock is invalid at root.name: unknown key \"name\""
    );
    // A root-only field on an entry.
    assert_eq!(
        small_with(
            &["packages", "a@1.0.0", "dev_dependencies"],
            json!({"x": "1"})
        ),
        "fuzi.lock is invalid at packages[\"a@1.0.0\"].dev_dependencies: unknown key \"dev_dependencies\""
    );
    // Duplicates, at every depth: serde_json's own map would keep the last.
    let text = String::from_utf8(serde_json::to_vec_pretty(&small()).unwrap()).unwrap();
    let dup = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        refusal_of(text.replacen(from, to, 1).as_bytes())
    };
    assert_eq!(
        dup("\"root\": {", "\"root\": {\"dependencies\": {}, "),
        "fuzi.lock is invalid at root.dependencies: \"dependencies\" appears twice"
    );
    assert_eq!(
        dup("\"m\": \"^3.0.0\"", "\"m\": \"^3.0.0\", \"m\": \"^3.1.0\""),
        "fuzi.lock is invalid at packages[\"a@1.0.0\"].dependencies.m: \"m\" appears twice"
    );
    assert_eq!(
        dup("\"packages\": {", "\"packages\": {\"m@3.1.0\": {}, "),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"]: \"m@3.1.0\" appears twice"
    );
    assert_eq!(
        dup(
            "\"fuzi_lock_version\": 1",
            "\"fuzi_lock_version\": 1, \"fuzi_lock_version\": 1"
        ),
        "fuzi.lock is invalid at fuzi_lock_version: \"fuzi_lock_version\" appears twice"
    );
    // Inside a raw value.
    let mut lock = small();
    lock["packages"]["m@3.1.0"]["engines"] = json!({"node": ">=18"});
    let text = String::from_utf8(serde_json::to_vec_pretty(&lock).unwrap()).unwrap();
    let text = text.replacen(
        "\"node\": \">=18\"",
        "\"node\": \">=18\", \"node\": \">=20\"",
        1,
    );
    assert_eq!(
        refusal_of(text.as_bytes()),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].engines.node: \"node\" appears twice"
    );
}

#[test]
fn keys_must_be_one_name_at_one_version() {
    let key = |key: &str| refusal(&lock_json(&[(key, json!({}))], json!({})));
    assert_eq!(
        refusal(
            &json!({"fuzi_lock_version": 1, "packages": {"m": entry("m", "1.0.0", &json!({}))}, "root": {}})
        ),
        "fuzi.lock is invalid at packages.m: \"m\" is not a name@version: it has no @version"
    );
    assert_eq!(
        key("Bad Name@1.0.0"),
        format!(
            "fuzi.lock is invalid at packages[\"Bad Name@1.0.0\"]: \"Bad Name@1.0.0\" is not a name@version: {}",
            PackageName::parse("Bad Name").unwrap_err().reason
        )
    );
    assert!(key("m@1.0").contains("is not a name@version: "));
    // A version is spelled as npm prints it.
    assert_eq!(
        key("m@v1.0.0"),
        "fuzi.lock is invalid at packages[\"m@v1.0.0\"]: \"m@v1.0.0\" is not a name@version: it is not spelled as npm prints the version (1.0.0)"
    );
    // A scope's `@` is the name's.
    assert!(read(&lock_json(&[("@s/m@1.0.0", json!({}))], json!({}))).is_ok());
    // Build metadata is outside a version's identity.
    assert_eq!(
        refusal(&lock_json(
            &[("m@1.0.0+a", json!({})), ("m@1.0.0+b", json!({}))],
            json!({})
        )),
        "fuzi.lock is invalid at packages[\"m@1.0.0+b\"]: m@1.0.0+a and m@1.0.0+b are one version"
    );
}

#[test]
fn missing_fields_and_shapes() {
    assert_eq!(
        refusal(&json!({"fuzi_lock_version": 1, "root": {}})),
        "fuzi.lock is invalid at the top: packages is missing"
    );
    assert_eq!(
        refusal(&json!({"fuzi_lock_version": 1, "packages": {}})),
        "fuzi.lock is invalid at the top: root is missing"
    );
    for field in ["source", "resolved", "integrity"] {
        let mut lock = small();
        lock["packages"]["m@3.1.0"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert_eq!(
            refusal(&lock),
            format!("fuzi.lock is invalid at packages[\"m@3.1.0\"]: {field} is missing")
        );
    }
    assert_eq!(
        small_with(&["packages"], json!([])),
        "fuzi.lock is invalid at packages: it is not an object"
    );
    assert_eq!(
        small_with(&["packages", "m@3.1.0", "os"], json!("linux")),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].os: it is not an array of strings"
    );
    assert_eq!(
        small_with(&["packages", "a@1.0.0", "dependencies", "m"], json!(3)),
        "fuzi.lock is invalid at packages[\"a@1.0.0\"].dependencies.m: it is not a string"
    );
    assert_eq!(
        small_with(&["packages", "m@3.1.0", "resolved"], json!(1)),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].resolved: it is not a string"
    );
    assert_eq!(
        small_with(&["packages", "m@3.1.0", "has_install_script"], json!("yes")),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].has_install_script: it is not true"
    );
    assert_eq!(
        small_with(&["packages", "m@3.1.0", "deprecated"], json!(1)),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].deprecated: it is not a string or true"
    );
    assert_eq!(
        small_with(&["packages", "m@3.1.0", "deprecated"], json!({"m": "x"})),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].deprecated: it is not a string or true"
    );
    assert_eq!(
        small_with(&["packages", "a@1.0.0", "slots", "m"], json!(3)),
        "fuzi.lock is invalid at packages[\"a@1.0.0\"].slots.m: it is not a string"
    );
    // Explicit empties and `false` read as absent.
    let mut lock = small();
    let m = &mut lock["packages"]["m@3.1.0"];
    m["dependencies"] = json!({});
    m["os"] = json!([]);
    m["has_install_script"] = json!(false);
    m["deprecated"] = json!(false);
    m["engines"] = json!({});
    assert_eq!(read(&lock).unwrap(), read(&small()).unwrap());
}

#[test]
fn npm_field_refusals() {
    let at = |field: &str, value: Value| small_with(&["packages", "m@3.1.0", field], value);
    // The integrity is npm's one sha512 token, never another algorithm the
    // engine's content hash would take.
    let sha256 = fuz_package::test_support::sha256_sri(b"x");
    let blake3 = format!("blake3-{}", "A".repeat(43) + "=");
    for value in [
        sha256.clone(),
        blake3,
        "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
        format!("{STAND_IN_SHA512} {sha256}"),
        "sha512-short".to_string(),
    ] {
        assert_eq!(
            at("integrity", json!(value)),
            format!(
                "fuzi.lock is invalid at packages[\"m@3.1.0\"].integrity: \"{value}\" is not a sha512 integrity"
            )
        );
    }
    assert_eq!(
        at("source", json!("fuz_registry")),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].source: source \"fuz_registry\" is not one this fuzi reads (npm)"
    );
    assert_eq!(
        at(
            "resolved",
            json!("http://registry.npmjs.org/m/-/m-3.1.0.tgz")
        ),
        format!(
            "fuzi.lock is invalid at packages[\"m@3.1.0\"].resolved: {}",
            crate::classify::resolved_refusal("http://registry.npmjs.org/m/-/m-3.1.0.tgz")
                .unwrap()
                .why()
        )
    );
    assert_eq!(
        at("os", json!(["!any"])),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].os: malformed platform token (!any)"
    );
    assert_eq!(
        at("bin", json!({"../evil": "x.js"})),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].bin[\"../evil\"]: command escapes .bin (../evil)"
    );
    assert_eq!(
        at("bin", json!({"x": "../../etc/passwd"})),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].bin.x: target escapes the package (../../etc/passwd)"
    );
    assert_eq!(
        small_with(&["packages", "a@1.0.0", "slots", "m"], json!("x")),
        "fuzi.lock is invalid at packages[\"a@1.0.0\"].slots.m: \"x\" is neither a line (3, 0.30) nor a version (2.3.2)"
    );
    assert_eq!(
        at("bundled", json!({"node_modules/x": {"version": "1.0.0"}})),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].bundled: bundled packages without bundle_dependencies"
    );
    assert_eq!(
        at("bundled", json!({})),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].bundled: bundled packages without bundle_dependencies"
    );
    assert_eq!(
        small_with(&["projections"], json!({"package_lock_blake3": "ABC"})),
        "fuzi.lock is invalid at projections.package_lock_blake3: \"ABC\" is not a blake3 digest (64 lowercase hex digits)"
    );
    assert_eq!(
        small_with(
            &["projections"],
            json!({"yarn_lock_blake3": "0".repeat(64)})
        ),
        "fuzi.lock is invalid at projections.yarn_lock_blake3: unknown key \"yarn_lock_blake3\""
    );
    // Untrusted text is escaped where it prints.
    assert_eq!(
        at("source", json!("np\u{202e}m")),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].source: source \"np\\u{202e}m\" is not one this fuzi reads (npm)"
    );
}

/// `libc` is written as declared, a `null` element raw as npm writes it
/// (`"libc": [null]`), and read back as a token no host matches.
#[test]
fn a_null_libc_element_round_trips_raw() {
    for libc in [json!([null]), json!(["glibc", null])] {
        let mut lock = small();
        lock["packages"]["m@3.1.0"]["os"] = json!(["linux"]);
        lock["packages"]["m@3.1.0"]["libc"] = libc.clone();
        lock["packages"]["m@3.1.0"]["bundle_dependencies"] = json!(["t"]);
        lock["packages"]["m@3.1.0"]["dependencies"] = json!({"t": "1"});
        lock["packages"]["m@3.1.0"]["bundled"] =
            json!({"node_modules/t": {"version": "1.0.0", "libc": libc}});
        let read = read(&lock).unwrap();
        let bytes = read.to_bytes();
        assert_eq!(FuziLock::read(&bytes).unwrap().to_bytes(), bytes);
        let written: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(written["packages"]["m@3.1.0"]["libc"], libc);
        assert_eq!(
            written["packages"]["m@3.1.0"]["bundled"]["node_modules/t"]["libc"],
            libc
        );
        let id = InstanceId {
            name: PackageName::parse("m").unwrap(),
            version: NpmVersion::parse("3.1.0").unwrap(),
        };
        let platform = &read.packages[&id].platform;
        for host_libc in [Libc::Glibc, Libc::Musl] {
            let host = Platform {
                os: Os::Linux,
                cpu: Cpu::X64,
                libc: Some(host_libc),
            };
            assert!(
                !host.matches_axes(&platform.os, &platform.cpu, &platform.libc),
                "{libc} on {host_libc:?}"
            );
        }
    }
    assert_eq!(
        small_with(&["packages", "m@3.1.0", "libc"], json!([1])),
        "fuzi.lock is invalid at packages[\"m@3.1.0\"].libc: it is not an array of strings or nulls"
    );
}

#[test]
fn every_npm_field_round_trips() {
    let mut lock = small();
    lock["projections"] = json!({"package_lock_blake3": "0123456789abcdef".repeat(4)});
    lock["root"]["peer_dependencies_meta"] = json!({"p": {"optional": true}});
    lock["root"]["peer_dependencies"] = json!({"p": "^1"});
    lock["packages"]["m@3.1.0"] = entry(
        "m",
        "3.1.0",
        &json!({
            "os": ["linux", "!win32"], "cpu": ["any"], "libc": ["glibc"],
            "bin": {"m": "./bin/m.js"},
            "has_install_script": true,
            "engines": ["node >= 0.6"],
            "deprecated": true,
            "peer_dependencies": {"q": "^2"},
            "optional_dependencies": {"q": "^2"},
            "peer_dependencies_meta": {"q": {"optional": false}, "zz": {"optional": true}},
            "bundle_dependencies": ["tslib"],
            "dependencies": {"tslib": "^2.4.0"},
            "bundled": {
                "node_modules/tslib": {
                    "version": "2.8.1", "license": "0BSD", "funding": {"url": "https://x"},
                    "dependencies": {"y": "1"}, "bin": {"t": "t.js"}, "deprecated": "old",
                    "has_install_script": true, "os": ["linux"], "engines": {"node": "*"}
                }
            }
        }),
    );
    let read = read(&lock).unwrap();
    let bytes = read.to_bytes();
    assert_eq!(FuziLock::read(&bytes).unwrap(), read);
    assert_eq!(FuziLock::read(&bytes).unwrap().to_bytes(), bytes);
    // As the reader took it (sorted keys at every depth, arrays in order).
    let written: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(written["packages"]["m@3.1.0"], lock["packages"]["m@3.1.0"]);
    assert_eq!(written["root"], lock["root"]);
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        text.contains("\"cpu\": [\n        \"any\"\n      ],"),
        "{text}"
    );
}

#[test]
fn invisible_characters_are_written_escaped() {
    let mut lock = small();
    lock["packages"]["m@3.1.0"]["deprecated"] = json!("use n\u{202e}gnp.exe\u{200b}");
    let read = read(&lock).unwrap();
    let text = String::from_utf8(read.to_bytes()).unwrap();
    assert!(
        text.contains(r#""deprecated": "use n\u202egnp.exe\u200b","#),
        "{text}"
    );
    assert_eq!(FuziLock::read(text.as_bytes()).unwrap(), read);
}

// --- the derivation's violations ----------------------------------------------

#[test]
fn a_merge_union_of_two_versions_without_a_slot_is_drift() {
    // Two branches each moved `m` and a union kept both entries.
    let lock = lock_json(
        &[
            ("a@1.0.0", json!({"dependencies": {"m": "^3.0.0"}})),
            ("m@3.1.0", json!({})),
            ("m@3.2.0", json!({})),
        ],
        json!({"dependencies": {"a": "^1.0.0", "m": "^3.0.0"}}),
    );
    assert_eq!(
        violations(&lock),
        [
            "package.json depends on m ^3.0.0, and fuzi.lock holds 2 versions of m (3.1.0, 3.2.0); the edge names no slot",
            "a@1.0.0 depends on m ^3.0.0, and fuzi.lock holds 2 versions of m (3.1.0, 3.2.0); the edge names no slot",
        ]
    );
    let drift: GraphDrift<NpmLock> = derive_graph(&read(&lock).unwrap()).unwrap_err();
    assert_eq!(
        drift.to_string(),
        "fuzi.lock no longer describes one settled graph (a merge or an edit changed it):\n  \
         package.json depends on m ^3.0.0, and fuzi.lock holds 2 versions of m (3.1.0, 3.2.0); the edge names no slot\n  \
         a@1.0.0 depends on m ^3.0.0, and fuzi.lock holds 2 versions of m (3.1.0, 3.2.0); the edge names no slot\n\
         — run fuzi install without --frozen to resolve it again"
    );
}

/// A hand edit can encode a graph the resolver refuses for placement: each
/// refusal is a drift line, in the resolver's text.
#[test]
fn a_lock_encoding_a_graph_no_tree_holds_is_drift() {
    let exposed = lock_json(
        &[
            (
                "postcss-load-config@6.0.1",
                json!({
                    "peer_dependencies": {"yaml": "^2.4.2"},
                    "peer_dependencies_meta": {"yaml": {"optional": true}}
                }),
            ),
            ("yaml@1.10.2", json!({})),
        ],
        json!({"dependencies": {"postcss-load-config": "^6.0.0", "yaml": "^1.10.0"}}),
    );
    let drift: GraphDrift<NpmLock> = derive_graph(&read(&exposed).unwrap()).unwrap_err();
    assert_eq!(
        drift.to_string(),
        "fuzi.lock no longer describes one settled graph (a merge or an edit changed it):\n  \
         postcss-load-config@6.0.1's optional peer yaml ^2.4.2 does not match yaml@1.10.2, which package.json's yaml ^1.10.0 puts at the top of node_modules, where every package sees it — upgrade postcss-load-config@6.0.1, or change package.json's range for yaml\n\
         — run fuzi install without --frozen to resolve it again"
    );

    let picomatch_2 = json!({"dependencies": {"picomatch": "^2.0.0"}, "slots": {"picomatch": "2"}});
    let bound = lock_json(
        &[
            ("anymatch@1.0.0", picomatch_2.clone()),
            ("chokidar@1.0.0", picomatch_2.clone()),
            ("micromatch@1.0.0", picomatch_2.clone()),
            ("readdirp@1.0.0", picomatch_2),
            (
                "fdir@6.5.0",
                json!({
                    "peer_dependencies": {"picomatch": "^4.0.0"},
                    "peer_dependencies_meta": {"picomatch": {"optional": true}},
                    "slots": {"picomatch": "4"}
                }),
            ),
            ("picomatch@2.3.1", json!({})),
            ("picomatch@4.0.3", json!({})),
            (
                "svelte-check@4.3.0",
                json!({"dependencies": {"fdir": "^6.2.0"}}),
            ),
            (
                "tinyglobby@0.2.15",
                json!({
                    "dependencies": {"fdir": "^6.5.0", "picomatch": "^4.0.3"},
                    "slots": {"picomatch": "4"}
                }),
            ),
        ],
        json!({"dependencies": {
            "anymatch": "^1.0.0", "chokidar": "^1.0.0", "micromatch": "^1.0.0",
            "readdirp": "^1.0.0", "svelte-check": "^4.0.0", "tinyglobby": "^0.2.0"
        }}),
    );
    let drift: GraphDrift<NpmLock> = derive_graph(&read(&bound).unwrap()).unwrap_err();
    assert_eq!(
        drift.to_string(),
        "fuzi.lock no longer describes one settled graph (a merge or an edit changed it):\n  \
         fuzi builds no node_modules layout for this graph: none may exist, or one its placement rules don't build:\n    \
         fdir@6.5.0's optional peer picomatch ^4.0.0 binds to picomatch@4.0.3, which only optional peers would keep where fdir@6.5.0 sees it (npm ci leaves such a copy out)\n  \
         — upgrade fdir@6.5.0\n\
         — run fuzi install without --frozen to resolve it again"
    );
}

/// The fallback for an invariant the derivation names no line for: plain
/// text, never a `Debug` dump of the graph's types.
#[test]
fn an_unnamed_invariant_prints_a_plain_line() {
    let violation: fuz_package::LockViolation<NpmSemver, PackageName> =
        fuz_package::LockViolation::Invariant(fuz_package::InvariantViolation::SeveralInstances {
            name: PackageName::parse("m").unwrap(),
            versions: vec![NpmVersion::parse("1.0.0").unwrap()],
        });
    assert_eq!(
        violation.line("fuzi", "package.json"),
        "fuzi.lock's graph breaks an invariant fuzi names no line for (a bug in fuzi)"
    );
}

#[test]
fn each_graph_violation_has_its_line() {
    let root = |deps: Value| json!({ "dependencies": deps });
    // No version, a version that doesn't satisfy, and nothing depending.
    assert_eq!(
        violations(&lock_json(
            &[("x@1.0.0", json!({}))],
            root(json!({"m": "^3"}))
        )),
        [
            "package.json depends on m ^3, and fuzi.lock holds no version of m",
            "x@1.0.0 is in fuzi.lock, and nothing depends on it",
        ]
    );
    assert_eq!(
        violations(&lock_json(
            &[("m@2.0.0", json!({}))],
            root(json!({"m": "^3"}))
        )),
        ["package.json depends on m ^3, which m@2.0.0 does not satisfy"]
    );
    // Slots.
    let two = |slot: Value| {
        lock_json(
            &[
                (
                    "a@1.0.0",
                    json!({"dependencies": {"m": "*"}, "slots": {"m": slot}}),
                ),
                ("m@3.1.0", json!({})),
                ("m@3.2.0", json!({})),
                ("m@4.0.0", json!({})),
            ],
            json!({"dependencies": {"a": "1", "m": "^4"}, "slots": {"m": "4"}}),
        )
    };
    assert_eq!(
        violations(&two(json!("5"))),
        [
            "a@1.0.0's edge to m names slot \"5\", which none of m's versions (3.1.0, 3.2.0, 4.0.0) sits in",
        ]
    );
    assert_eq!(
        violations(&two(json!("3"))),
        ["a@1.0.0's edge to m names slot \"3\", which 3.1.0 and 3.2.0 both sit in"]
    );
    let one = |slot: Option<&str>, peer: bool| {
        let mut a = json!({"dependencies": {"m": "^3"}});
        if let Some(slot) = slot {
            a["slots"] = json!({ "m": slot });
        }
        if peer {
            a = json!({"peer_dependencies": {"m": "^3"}});
        }
        lock_json(
            &[("a@1.0.0", a), ("m@3.1.0", json!({}))],
            root(json!({"a": "1", "m": "^3"})),
        )
    };
    assert_eq!(
        violations(&one(Some("3"), false)),
        ["a@1.0.0's edge to m names slot \"3\", and fuzi.lock holds one version of m"]
    );
    let mut stray = one(None, false);
    stray["packages"]["a@1.0.0"]["slots"] = json!({"zz": "1"});
    assert_eq!(
        violations(&stray),
        ["a@1.0.0 names a slot for zz, which it does not depend on"]
    );
    let no_version = lock_json(
        &[(
            "a@1.0.0",
            json!({"optional_dependencies": {"zz": "^1"}, "slots": {"zz": "1"}}),
        )],
        root(json!({"a": "1"})),
    );
    assert_eq!(
        violations(&no_version),
        ["a@1.0.0's edge to zz names slot \"1\", and fuzi.lock holds no version of zz"]
    );
    // One instance named by two slot texts.
    let named_twice = lock_json(
        &[
            (
                "a@1.0.0",
                json!({"dependencies": {"m": "^3"}, "slots": {"m": "3.1.0"}}),
            ),
            ("m@3.1.0", json!({})),
            ("m@4.0.0", json!({})),
        ],
        json!({"dependencies": {"a": "1", "m": "^3 || ^4"}, "slots": {"m": "3"}}),
    );
    assert_eq!(
        violations(&named_twice),
        [
            "m@3.1.0 is named by two slots (\"3\", \"3.1.0\")",
            "m@4.0.0 is in fuzi.lock, and nothing depends on it",
        ]
    );
    // Peers to a name with two instances.
    let peers = |class: &str, slot: Option<&str>, meta: bool| {
        let mut a = json!({ class: {"m": "^3 || ^4"} });
        if meta {
            a["peer_dependencies_meta"] = json!({"m": {"optional": true}});
        }
        if let Some(slot) = slot {
            a["slots"] = json!({ "m": slot });
        }
        lock_json(
            &[
                ("a@1.0.0", a),
                ("m@3.1.0", json!({})),
                ("m@4.0.0", json!({})),
            ],
            json!({"dependencies": {"a": "1", "m": "^3 || ^4"}, "slots": {"m": "4"},
                   "dev_dependencies": {"k": "1"}}),
        )
    };
    let lines = |lock: &Value| {
        violations(lock)
            .into_iter()
            .filter(|l| !l.contains("holds no version of k"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        lines(&peers("peer_dependencies", Some("3"), false)),
        [
            "a@1.0.0's peer m ^3 || ^4 needs the one m, and fuzi.lock holds 2 versions (3.1.0, 4.0.0)"
        ]
    );
    assert_eq!(
        lines(&peers("peer_dependencies", Some("3"), true)),
        ["a@1.0.0's optional peer m ^3 || ^4 matches 2 of fuzi.lock's versions (3.1.0, 4.0.0)"]
    );
    assert_eq!(
        lines(&peers("peer_dependencies", None, true)),
        // The broken edge reaches both instances: `m@3.1.0` isn't
        // reported again as reached by nothing.
        [
            "a@1.0.0's optional peer m ^3 || ^4 matches 2 of fuzi.lock's versions (3.1.0, 4.0.0); the edge names no slot"
        ]
    );
    // Untrusted names are escaped.
    assert_eq!(
        violations(&lock_json(&[], root(json!({"m": "^3\u{1b}[2J"})))),
        ["package.json depends on m ^3\\u{1b}[2J, and fuzi.lock holds no version of m"]
    );
}

#[test]
fn absences_derive_as_the_resolver_writes_them() {
    // An optional dependency no version satisfies, an optional peer with
    // no instance, one the instance doesn't satisfy (held by `b`, where `a`
    // doesn't see it), and an optional dependency npm drops for its spec.
    let lock = lock_json(
        &[
            (
                "a@1.0.0",
                json!({
                    "optional_dependencies": {"gone": "^9", "git": "github:x/y"},
                    "peer_dependencies": {"p": "^1", "m": "^9"},
                    "peer_dependencies_meta": {"p": {"optional": true}, "m": {"optional": true}},
                }),
            ),
            ("b@1.0.0", json!({"dependencies": {"m": "^3"}})),
            ("m@3.1.0", json!({})),
        ],
        json!({"dependencies": {"a": "1", "b": "1"}}),
    );
    let lock = read(&lock).unwrap();
    let graph = derive_graph(&lock).unwrap();
    let a = &graph.instances[&InstanceId {
        name: PackageName::parse("a").unwrap(),
        version: v("1.0.0"),
    }];
    let absent = |class: DepClass, name: &str| match &a.edges[&class]
        [&PackageName::parse(name).unwrap()]
        .target
    {
        EdgeTarget::Absent(absence) => format!("{absence:?}"),
        other @ EdgeTarget::Instance(_) => panic!("{other:?}"),
    };
    assert!(absent(DepClass::Optional, "gone").starts_with("Dropped(NoVersion"));
    assert!(absent(DepClass::Optional, "git").starts_with("Dropped(NotRegistry"));
    assert_eq!(absent(DepClass::OptionalPeer, "p"), "NotRequired");
    assert!(absent(DepClass::OptionalPeer, "m").starts_with("Unsatisfied"));
}

// --- the staleness guard -------------------------------------------------------

#[test]
fn staleness_lines() {
    let manifest = json!({
        "dependencies": {"a": "^1.0.0", "n": "^1", "o": "1"},
        "optionalDependencies": {"o": "1"},
        "peerDependencies": {"m": "^3.0.0"},
        "peerDependenciesMeta": {"m": {"optional": true}},
    });
    let lock = read(&small()).unwrap();
    let policy = read_policy(None).unwrap();
    let stale = check_stale(&lock, &fuzi_lock_root(&manifest), &policy).unwrap_err();
    assert_eq!(
        stale.to_string(),
        "package.json drifted from fuzi.lock (fuzi install resolves it again; --frozen refuses):\n  \
         dependencies: `n` in package.json, missing from fuzi.lock\n  \
         dependencies: `m` in fuzi.lock, missing from package.json\n  \
         optionalDependencies: `o` in package.json, missing from fuzi.lock\n  \
         peerDependencies: `m` in package.json, missing from fuzi.lock\n  \
         peerDependenciesMeta: package.json and fuzi.lock differ"
    );
    let moved = json!({"dependencies": {"a": "^1.1.0", "m": "^3.0.0"}});
    assert_eq!(
        check_stale(&lock, &fuzi_lock_root(&moved), &policy)
            .unwrap_err()
            .lines[0]
            .line::<NpmLock>(),
        "dependencies: `a` range differs (package.json `^1.1.0` vs fuzi.lock `^1.0.0`)"
    );
    // The project's text is untrusted: a spec's bidi and control
    // characters print escaped, so the multi-line `Display` prints as is.
    let hostile = json!({"dependencies": {"a": "^1\u{202e}\n2", "m": "^3.0.0"}});
    assert_eq!(
        check_stale(&lock, &fuzi_lock_root(&hostile), &policy)
            .unwrap_err()
            .to_string()
            .lines()
            .nth(1),
        Some(
            "  dependencies: `a` range differs (package.json `^1\\u{202e}\\n2` vs fuzi.lock `^1.0.0`)"
        )
    );
    let same =
        json!({"dependencies": {"a": "^1.0.0", "m": "^3.0.0"}, "fuz": {"cooldown": {"days": 9}}});
    let cooldown = read_policy(same.get("fuz")).unwrap();
    assert!(
        check_stale(&lock, &fuzi_lock_root(&same), &cooldown).is_ok(),
        "the cooldown never stales a lock"
    );
}

#[test]
fn staleness_holds_slots_to_the_allowances() {
    let lock = read(&lock_json(
        &[("m@3.1.0", json!({})), ("m@4.0.0", json!({}))],
        json!({"dependencies": {"m": "^3", "n": "^4"}, "slots": {"m": "3"}}),
    ))
    .unwrap();
    let manifest = json!({"dependencies": {"m": "^3", "n": "^4"}});
    let root = fuzi_lock_root(&manifest);
    let policy = |allow: Value| read_policy(Some(&json!({ "allow_versions": allow }))).unwrap();
    let lines = |allow: Value| {
        check_stale(&lock, &root, &policy(allow)).map_or_else(
            |s| s.lines.iter().map(StaleLineText::text).collect::<Vec<_>>(),
            |()| Vec::new(),
        )
    };
    assert_eq!(
        lines(json!({})),
        [
            "\"fuz\".allow_versions: fuzi.lock holds 2 versions of `m` (3.1.0, 4.0.0), and package.json allows one"
        ]
    );
    assert_eq!(
        lines(json!({"m": ["2", "4"]})),
        [
            "\"fuz\".allow_versions.m: fuzi.lock uses slot \"3\", which package.json no longer lists (2, 4)"
        ]
    );
    // Slots compare parsed; an allowance unused by the lock is no drift.
    assert!(lines(json!({"m": ["3", "4"], "q": ["1", "2"]})).is_empty());
}

/// A stale line's text, for `map`.
trait StaleLineText {
    fn text(&self) -> String;
}

impl StaleLineText for fuz_package::StaleLine<NpmSemver> {
    fn text(&self) -> String {
        self.line::<NpmLock>()
    }
}

// --- the round trip over random registries ---------------------------------------

/// `NpmMetadata` with no registry signature check, so a random registry's
/// unsigned versions can be new selections; everything else delegates.
struct Unverified<'a>(&'a NpmMetadata<FixtureMetadata>);

impl MetadataSource for Unverified<'_> {
    type Scheme = NpmSemver;
    type Name = PackageName;
    type Extra = NpmExtra;
    type Pattern = NpmNamePattern;
    type Error = FuziError;

    fn versions(
        &self,
        name: &PackageName,
    ) -> impl Future<Output = Result<fuz_package::VersionList<NpmSemver>, FuziError>> + Send {
        self.0.versions(name)
    }

    fn manifest(
        &self,
        name: &PackageName,
        version: &NpmVersion,
    ) -> impl Future<Output = Result<NpmManifest, FuziError>> + Send {
        self.0.manifest(name, version)
    }

    fn release_age(
        &self,
        name: &PackageName,
        version: &NpmVersion,
        cutoff: SystemTime,
    ) -> impl Future<Output = Result<fuz_package::ReleaseAge, FuziError>> + Send {
        self.0.release_age(name, version, cutoff)
    }

    fn verify(
        &self,
        _name: &PackageName,
        _version: &NpmVersion,
    ) -> impl Future<Output = Result<(), FuziError>> + Send {
        std::future::ready(Ok(()))
    }

    fn check_anchor(
        &self,
        name: &PackageName,
        version: &NpmVersion,
        manifest: &NpmManifest,
        anchor: &fuz_crypto::ContentHash,
    ) -> Result<(), FuziError> {
        self.0.check_anchor(name, version, manifest, anchor)
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const PROP_NAMES: &[&str] = &["a", "b", "c", "@s/d", "e"];
const PROP_VERSIONS: &[&str] = &["1.0.0", "1.1.0", "2.0.0", "0.3.1"];
const PROP_RANGES: &[&str] = &[
    "^1.0.0", "^2.0.0", ">=1.0.0", "1.0.0", "~1.1.0", "*", "^0.3.0", "1 || 2", " ^1.1.0 ",
];

/// Declare `name` in `map` with a random spec.
fn prop_put(rng: &mut Rng, fields: &mut Value, map: &str, name: &str) {
    let spec = match rng.below(20) {
        0 => "file:../x".to_string(),
        1 => "github:x/y".to_string(),
        _ => (*rng.pick(PROP_RANGES)).to_string(),
    };
    fields[map][name] = json!(spec);
}

/// One random version's manifest fields.
fn prop_fields(rng: &mut Rng, own: &str) -> Value {
    let mut fields = json!({});
    for _ in 0..rng.below(4) {
        let name = *rng.pick(PROP_NAMES);
        if name == own {
            continue;
        }
        match rng.below(10) {
            0..=4 => prop_put(rng, &mut fields, "dependencies", name),
            5 | 6 => prop_put(rng, &mut fields, "optionalDependencies", name),
            7 | 8 => {
                prop_put(rng, &mut fields, "peerDependencies", name);
                if rng.chance(50) {
                    fields["peerDependenciesMeta"][name] = json!({"optional": true});
                }
            }
            _ => {
                // Listed twice: npm's optionalDedupe, and gro's peer and
                // optional `vitest`.
                prop_put(rng, &mut fields, "dependencies", name);
                let other = if rng.chance(50) {
                    "optionalDependencies"
                } else {
                    "peerDependencies"
                };
                prop_put(rng, &mut fields, other, name);
            }
        }
    }
    if rng.chance(10) {
        fields["bundleDependencies"] = json!(["zz-bundled"]);
        fields["dependencies"]["zz-bundled"] = json!("^1.0.0");
    }
    if rng.chance(25) {
        fields["engines"] = rng
            .pick(&[
                json!({"node": ">=18"}),
                json!("node >= 0.6"),
                json!(["node"]),
                json!({}),
                json!(false),
            ])
            .clone();
    }
    if rng.chance(15) {
        fields["deprecated"] = rng
            .pick(&[
                json!("use x"),
                json!(true),
                json!(""),
                json!("use \u{202e}y"),
            ])
            .clone();
    }
    if rng.chance(15) {
        fields["hasInstallScript"] = json!(true);
    }
    if rng.chance(20) {
        fields["bin"] = rng
            .pick(&[json!("./cli.js"), json!({"x": "bin/x.js", "y": "./y"})])
            .clone();
    }
    if rng.chance(15) {
        fields["os"] = rng
            .pick(&[
                json!(["linux"]),
                json!(["!win32"]),
                json!(["darwin", "linux"]),
            ])
            .clone();
        if rng.chance(50) {
            fields["cpu"] = rng.pick(&[json!(["x64"]), json!(["any"])]).clone();
        }
        if rng.chance(60) {
            fields["libc"] = rng
                .pick(&[
                    json!(["glibc"]),
                    json!(["musl"]),
                    json!([null]),
                    json!(["!musl"]),
                ])
                .clone();
        }
    }
    if rng.chance(5) {
        fields["peerDependenciesMeta"]["zz"] = json!({"optional": true});
    }
    fields
}

/// Two lines of one name in a case: the root needs `x ^1`, every version
/// of `y` needs `x ^2` (as a dependency, or as an optional peer that binds
/// to a slot), and every version of `z` needs `x` by a range both lines
/// answer.
#[derive(Clone, Copy)]
struct TwoLines {
    x: &'static str,
    y: &'static str,
    z: &'static str,
    peer: bool,
    /// `x@2.0.0` deprecated: a fresh pick for `z` routes to the lower
    /// slot, where the highest kept version is in the upper one.
    deprecated: bool,
}

/// A random registry and root manifest, and its two lines when it has them.
fn prop_case(seed: u64) -> (Vec<Doc>, Value, Option<TwoLines>) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let two_lines = rng.chance(50).then(|| {
        let mut names = PROP_NAMES.to_vec();
        let x = names.remove(rng.below(names.len()));
        let y = names.remove(rng.below(names.len()));
        let z = names.remove(rng.below(names.len()));
        TwoLines {
            x,
            y,
            z,
            peer: rng.chance(30),
            deprecated: rng.chance(50),
        }
    });
    let mut docs = Vec::new();
    for name in PROP_NAMES {
        let mut doc = Doc::new(name);
        for version in PROP_VERSIONS {
            // `x` has both lines whenever the case has two.
            if rng.chance(75) || two_lines.is_some_and(|t| t.x == *name) {
                let mut fields = prop_fields(&mut rng, name);
                if let Some(t) = two_lines {
                    if *name == t.y {
                        if t.peer {
                            fields["peerDependencies"][t.x] = json!("^2.0.0");
                            fields["peerDependenciesMeta"][t.x] = json!({"optional": true});
                        } else {
                            fields["dependencies"][t.x] = json!("^2.0.0");
                        }
                    }
                    if *name == t.z {
                        fields["dependencies"][t.x] = json!(rng.pick(&[">=1.0.0", "1 || 2"]));
                    }
                    if *name == t.x && *version == "2.0.0" {
                        if t.deprecated {
                            fields["deprecated"] = json!("use 1");
                        } else if let Some(map) = fields.as_object_mut() {
                            map.remove("deprecated");
                        }
                    }
                }
                doc = doc.unsigned(version, fields);
            }
        }
        docs.push(doc);
    }
    let mut manifest = json!({"name": "root", "version": "0.0.0"});
    if let Some(t) = two_lines {
        manifest["dependencies"][t.x] = json!("^1.0.0");
        manifest["dependencies"][t.y] = json!("*");
        manifest["dependencies"][t.z] = json!("*");
    }
    for _ in 0..=rng.below(3) {
        let name = *rng.pick(PROP_NAMES);
        let field = match rng.below(10) {
            0 | 1 => "devDependencies",
            2 => "optionalDependencies",
            3 => "peerDependencies",
            _ => "dependencies",
        };
        manifest[field][name] = json!(rng.pick(PROP_RANGES));
    }
    let allow: Map<String, Value> = PROP_NAMES
        .iter()
        .filter(|name| rng.chance(25) || two_lines.is_some_and(|t| t.x == **name))
        .map(|name| ((*name).to_string(), json!(["1", "2"])))
        .collect();
    manifest["fuz"] = json!({ "allow_versions": allow, "cooldown": {"days": 0} });
    if allow.is_empty() {
        manifest["fuz"]
            .as_object_mut()
            .unwrap()
            .remove("allow_versions");
    }
    (docs, manifest, two_lines)
}

/// The names a graph dropped for no version: a lock re-reads those.
fn dropped_for_no_version(resolution: &NpmResolution) -> BTreeSet<String> {
    let edges =
        std::iter::once(&resolution.root).chain(resolution.instances.values().map(|i| &i.edges));
    let mut names = BTreeSet::new();
    for edges in edges {
        for (name, edge) in edges.values().flatten() {
            if matches!(
                edge.target,
                EdgeTarget::Absent(Absence::Dropped(fuz_package::DropReason::NoVersion { .. }))
            ) {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// The round trip, `PROP_N` cases (default 400) from `PROP_SEED`: every
/// resolved graph writes a lock that reads back to itself and its bytes,
/// derives to the same graph, is not stale, and as the preference resolves
/// to the same graph and bytes with no source call (but for names an
/// optional dependency dropped for no version, which a lock never holds).
/// Each resolved graph places (`place_checked`), and the derived and
/// re-resolved graphs place to the same tree; the placement refusals are
/// tallied. `PROP_DUMP` prints a failing case's manifest, lock, and documents.
#[tokio::test]
async fn resolve_write_read_resolve_round_trips_with_no_source_calls() {
    let n: u64 = std::env::var("PROP_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400);
    let base: u64 = std::env::var("PROP_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    for seed in base..base + n {
        let (docs, manifest, two_lines) = prop_case(seed);
        let dir = project(&manifest);
        let input = match read_resolve_input(dir.path(), false, None, now()) {
            Ok(input) => input,
            Err(e) => panic!("seed {seed}: {e}"),
        };
        let metadata = registry(&docs);
        let first = match resolve(&Unverified(&metadata), &input, 8).await {
            Ok(resolution) => resolution,
            Err(ResolveError::Refused(refused)) => {
                *tally.entry("refused").or_default() += 1;
                for refusal in &refused.refusals {
                    match refusal {
                        ResolveRefusal::OptionalPeerExposed { .. } => {
                            *tally.entry("refusal optional_peer_exposed").or_default() += 1;
                        }
                        ResolveRefusal::TopSlotConflict { .. } => {
                            *tally.entry("refusal top_slot_conflict").or_default() += 1;
                        }
                        ResolveRefusal::NoLayout { bound, .. } => {
                            *tally.entry("refusal no_layout").or_default() += 1;
                            if !bound.is_empty() {
                                *tally
                                    .entry("no_layout for an optional-peer-only copy")
                                    .or_default() += 1;
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }
            Err(ResolveError::Source(_)) => {
                *tally.entry("source error").or_default() += 1;
                continue;
            }
        };
        *tally.entry("resolved").or_default() += 1;
        check_invariants(&input, &first).unwrap();

        let lock = write_fuzi_lock(&first, &manifest, &input.policy).unwrap();
        let bytes = lock.to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        for (what, marker) in [
            ("with slots", "\"slots\""),
            ("with bundled names", "\"bundle_dependencies\""),
            ("with libc", "\"libc\""),
            ("with an escape", "\\u202e"),
        ] {
            if text.contains(marker) {
                *tally.entry(what).or_default() += 1;
            }
        }
        if !dropped_for_no_version(&first).is_empty() {
            *tally.entry("with a no-version drop").or_default() += 1;
        }
        // The hard cases for the routes: `z`'s edge to `x` names a slot (two
        // kept slots answer it), and the lower one.
        if let Some(t) = two_lines {
            let z_slots = lock
                .packages
                .iter()
                .filter(|(id, _)| id.name.as_str() == t.z)
                .filter_map(|(_, entry)| entry.slots.get(t.x));
            for slot in z_slots {
                *tally.entry("z slotted").or_default() += 1;
                if slot.to_string() == "1" {
                    *tally.entry("z slotted to the lower line").or_default() += 1;
                }
            }
        }
        let read = FuziLock::read(&bytes)
            .unwrap_or_else(|e| panic!("seed {seed}: {e}\n{}", String::from_utf8_lossy(&bytes)));
        assert_eq!(read, lock, "seed {seed}: the lock read back differs");
        assert_eq!(read.to_bytes(), bytes, "seed {seed}: write(read(bytes))");
        let derived = derive_graph(&read).unwrap_or_else(|d| panic!("seed {seed}: {d}"));
        assert_eq!(
            graph_differences(&first, &derived),
            Vec::<String>::new(),
            "seed {seed}: the derived graph"
        );
        // A resolved graph places (the resolver refuses the rest), and the
        // lock's derived graph places to the resolution's tree.
        let (tree, excused) = fuz_package::test_support::place_checked(&first);
        assert_eq!(
            excused, None,
            "seed {seed}: a resolved graph that doesn't place"
        );
        // No copy is extraneous to arborist's flags (one only optional
        // peers keep, which `npm ci` drops).
        assert!(
            fuz_package::copy_flags(&first, &tree)
                .values()
                .all(|f| !f.extraneous),
            "seed {seed}: an extraneous copy"
        );
        assert_eq!(
            fuz_package::place(&derived),
            tree,
            "seed {seed}: the derived graph's tree"
        );
        assert!(
            check_stale(&read, &fuzi_lock_root(&manifest), &input.policy).is_ok(),
            "seed {seed}: stale"
        );

        let mut again = input.clone();
        prefer_fuzi_lock(&mut again, &read);
        let metadata = registry(&docs);
        let second = match resolve(&Unverified(&metadata), &again, 8).await {
            Ok(resolution) => resolution,
            Err(e) => panic!("seed {seed}: the lock as the preference: {e:?}"),
        };
        let fixture = metadata.session().source();
        let excused: usize = dropped_for_no_version(&first)
            .iter()
            .map(|name| {
                let (calls, refetches) = fixture.calls(name);
                calls + refetches + fixture.version_calls(name)
            })
            .sum();
        if std::env::var("PROP_DUMP").is_ok() && fixture.total_calls() != excused {
            for name in PROP_NAMES {
                eprintln!(
                    "calls {name}: {:?} {}",
                    fixture.calls(name),
                    fixture.version_calls(name)
                );
            }
            eprintln!("{}\n{}", manifest, String::from_utf8_lossy(&bytes));
            for doc in &docs {
                eprintln!("{}", String::from_utf8_lossy(&doc.document(false)));
            }
        }
        assert_eq!(
            fixture.total_calls() - excused,
            0,
            "seed {seed}: source calls with the lock as the preference"
        );
        if std::env::var("PROP_DUMP").is_ok() && !graph_differences(&first, &second).is_empty() {
            eprintln!("{}\n{}", manifest, String::from_utf8_lossy(&bytes));
            for doc in &docs {
                eprintln!("{}", String::from_utf8_lossy(&doc.document(false)));
            }
        }
        assert_eq!(
            graph_differences(&first, &second),
            Vec::<String>::new(),
            "seed {seed}: the graph"
        );
        assert_eq!(
            fuz_package::place(&second),
            tree,
            "seed {seed}: the re-resolved graph's tree"
        );
        let rewritten = write_fuzi_lock(&second, &manifest, &input.policy).unwrap();
        assert_eq!(rewritten.to_bytes(), bytes, "seed {seed}: the lock's bytes");
    }
    eprintln!("tally {tally:?}");
    assert!(
        tally.get("resolved").copied().unwrap_or_default() * 4 >= usize::try_from(n).unwrap(),
        "too few cases resolve to test anything: {tally:?}"
    );
}

#[test]
fn peer_meta_reads_by_js_truthiness() {
    let meta = json!({"a": {"optional": "yes"}, "b": {"optional": 0}, "c": null, "d": "x", "e": {"optional": {}}});
    for (name, optional) in [
        ("a", true),
        ("b", false),
        ("c", false),
        ("d", false),
        ("e", true),
        ("z", false),
    ] {
        assert_eq!(meta_marks_optional(Some(&meta), name), optional, "{name}");
    }
    assert!(!meta_marks_optional(None, "a"));
}

/// npm's lock keeps a manifest field when JS reads it as truthy and it is
/// not an empty object or array (`metaFieldFromPkg`).
#[test]
fn kept_raw_drops_what_npm_drops() {
    for dropped in [
        json!(null),
        json!(false),
        json!(0),
        json!(""),
        json!({}),
        json!([]),
    ] {
        assert_eq!(kept_raw(Some(&dropped)), None, "{dropped}");
    }
    for kept in [
        json!(true),
        json!(1),
        json!("x"),
        json!({"a": 1}),
        json!([1]),
    ] {
        assert_eq!(kept_raw(Some(&kept)), Some(kept.clone()), "{kept}");
    }
    assert_eq!(kept_raw(None), None);
}

/// `bundled: {}` (read, keeping no children) and no `bundled` (not read yet)
/// are two states, and each reads and writes back as itself.
#[test]
fn an_empty_bundled_is_not_an_absent_one() {
    let with = |bundled: Option<Value>| {
        let mut lock = small();
        lock["packages"]["m@3.1.0"]["bundle_dependencies"] = json!(["t"]);
        if let Some(bundled) = bundled {
            lock["packages"]["m@3.1.0"]["bundled"] = bundled;
        }
        let read = read(&lock).unwrap();
        let bytes = read.to_bytes();
        assert_eq!(FuziLock::read(&bytes).unwrap(), read);
        let written: Value = serde_json::from_slice(&bytes).unwrap();
        (read, written["packages"]["m@3.1.0"].get("bundled").cloned())
    };
    let (empty, empty_written) = with(Some(json!({})));
    let (absent, absent_written) = with(None);
    assert_eq!(empty_written, Some(json!({})));
    assert_eq!(absent_written, None);
    assert_ne!(empty, absent);
}
