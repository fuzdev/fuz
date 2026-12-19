//! npm's `bin` normalization: what npm makes of a package's declared `bin`
//! before it links it or writes it to `package-lock.json`.
//!
//! A registry manifest passes two normalizers in npm 12, in this order, and
//! [`registry_bins`] applies both:
//!
//! 1. npm-pick-manifest's `npm-normalize-package-bin` (6.0.0), on the version
//!    it picks: a string `bin` becomes `{<name>: bin}`, an array
//!    `{basename(path): path}`; then each command is the basename of the key
//!    with `\` and `:` read as `/`, and each target the path joined onto `/`
//!    (`.` and `..` resolved, so `./bin/x.js` is `bin/x.js` and `../../x` is
//!    `x`) less the leading `/`, `\` read as `/`. A pair with an empty command
//!    or target, or a target that isn't a string, is dropped.
//! 2. `@npmcli/package-json`'s `normalizePackageBin` (pacote's manifest
//!    normalization), which reads `:` in a target as `/` too and resolves
//!    the path again.
//!
//! The two steps differ where a `:` meets a `..`: `a:b/..` is dropped by the
//! first (`a:b` is one name, and `..` removes it), where reading the `:`
//! first would leave `a`. A root `package.json` passes the second alone
//! ([`root_bins`]).
//!
//! Keys are visited in JS's key order (array-index keys first, ascending,
//! then the document's order). In a registry manifest a command two keys
//! normalize to keeps the later key's target: step 1 builds a new object.
//! The root's step alone edits the object as it walks it, so a renamed key
//! writes its target onto a command already there, and that command's own
//! later turn keeps it: `{"a\\c": "1.js", "c": "2.js"}` is `c: 1.js` at the
//! root, `c: 2.js` from the registry.
//!
//! Each step assigns its commands into a plain object, and assigning
//! `__proto__` there sets the object's prototype instead (a string is
//! ignored): a command that normalizes to `__proto__` is dropped, whether
//! it is a key, an array element's basename or a renamed key's base. Only
//! a root `bin` that declares `__proto__` as its own key keeps it, as
//! `JSON.parse` defines it.
//!
//! An array element that isn't a string is a refusal. From the registry,
//! npm's `basename` throws on it and the install fails; at the root, npm
//! reads the whole `package.json` as `{}` without a word and installs
//! nothing it declares, which fuzi refuses rather than follow. A
//! `package-lock.json` entry's `bin` is never normalized: npm reads a lock
//! entry as the package's metadata and writes it back as it was.

use std::collections::BTreeMap;

use fuz_package::Json;

/// A JS object's own string keys as `Object.keys` lists them: array-index
/// keys (`0` to `2^32 − 2`, spelled canonically) first in ascending order,
/// then the rest in insertion order. Setting a key that exists keeps its
/// place and takes the new value.
#[derive(Debug, Default)]
struct JsObject<T> {
    members: Vec<(String, T)>,
}

impl<T> JsObject<T> {
    fn set(&mut self, key: String, value: T) {
        if let Some(slot) = self.members.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.members.push((key, value));
        }
    }

    fn delete(&mut self, key: &str) {
        self.members.retain(|(k, _)| k != key);
    }

    fn get(&self, key: &str) -> Option<&T> {
        self.members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// JS assignment, `object[key] = value`: [`set`](Self::set), except
    /// that `__proto__` without an own `__proto__` member reaches
    /// `Object.prototype`'s setter, which ignores a string, and nothing is
    /// set. `set` is `JSON.parse`'s define.
    fn assign(&mut self, key: String, value: T) {
        if key == "__proto__" && self.get(&key).is_none() {
            return;
        }
        self.set(key, value);
    }

    /// The keys in `Object.keys` order.
    fn keys(&self) -> Vec<String> {
        let mut indices: Vec<(u32, &str)> = Vec::new();
        let mut rest: Vec<&str> = Vec::new();
        for (key, _) in &self.members {
            match array_index(key) {
                Some(index) => indices.push((index, key)),
                None => rest.push(key),
            }
        }
        indices.sort_unstable();
        indices
            .into_iter()
            .map(|(_, key)| key)
            .chain(rest)
            .map(str::to_string)
            .collect()
    }
}

/// The array index a key spells (`0` to `2^32 − 2`, no leading zero), or
/// `None`.
fn array_index(key: &str) -> Option<u32> {
    if key.is_empty() || (key.len() > 1 && key.starts_with('0')) {
        return None;
    }
    if !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    key.parse::<u32>().ok().filter(|&n| n != u32::MAX)
}

/// Node's `path.posix.basename`: the last segment, trailing `/`s ignored.
fn basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or("")
}

/// `path.posix.join('/', path)` less its leading `/`: the path resolved
/// against the root (`.` and `..` resolved, `..` never above the root,
/// repeated `/` collapsed, a trailing `/` kept), empty when it resolves to
/// the root.
fn resolve_rooted(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut out = parts.join("/");
    if !out.is_empty() && path.ends_with('/') {
        out.push('/');
    }
    out
}

/// `@npmcli/package-json`'s `secureAndUnixifyPath`: `\` and `:` read as
/// `/`, then the path resolved against the root; empty for the root
/// itself.
fn secure_and_unixify(path: &str) -> String {
    resolve_rooted(&path.replace(['\\', ':'], "/"))
}

/// A `bin` value as npm's normalizers branch on it.
enum Shape<'a> {
    /// JS-falsy or another non-object shape: no bins.
    Nothing,
    /// A string.
    Text(&'a str),
    /// An array: each element must be a string.
    List(&'a [Json]),
    /// An object: each member's value a string or not.
    Object(JsObject<Option<String>>),
}

fn shape_of_json(bin: &Json) -> Shape<'_> {
    match bin {
        Json::String(text) if !text.is_empty() => Shape::Text(text),
        Json::Array(items) => Shape::List(items),
        Json::Object(members) => {
            // `JSON.parse` keeps a repeated key at its first place, with
            // its last value.
            let mut object = JsObject::default();
            for (key, value) in members {
                let text = match value {
                    Json::String(text) => Some(text.clone()),
                    _ => None,
                };
                object.set(key.clone(), text);
            }
            Shape::Object(object)
        }
        _ => Shape::Nothing,
    }
}

/// An array `bin` as both normalizers read it: `{basename(path): path}`,
/// keys unixified only later.
///
/// # Errors
///
/// The first element that isn't a string, as a detail.
fn from_list(items: &[Json]) -> Result<JsObject<Option<String>>, String> {
    let mut object = JsObject::default();
    for (index, item) in items.iter().enumerate() {
        let Json::String(path) = item else {
            return Err(format!("bin[{index}] is not a string ({})", item.shape()));
        };
        object.assign(basename(path).to_string(), Some(path.clone()));
    }
    Ok(object)
}

/// Step 1, npm-normalize-package-bin's `normalizeObject`.
fn pick_manifest_step(orig: &JsObject<Option<String>>) -> JsObject<String> {
    let mut clean = JsObject::default();
    for key in orig.keys() {
        let base = resolve_rooted(basename(&key.replace(['\\', ':'], "/")));
        let Some(Some(target)) = orig.get(&key) else {
            continue;
        };
        if base.is_empty() {
            continue;
        }
        let target = resolve_rooted(&target.replace('\\', "/"));
        if target.is_empty() {
            continue;
        }
        clean.assign(base, target);
    }
    clean
}

/// Step 2, `@npmcli/package-json`'s `normalizePackageBin` over an object:
/// a `for…in` over the keys as they were when it started, each reading the
/// value as it is now, a key deleted before its turn skipped.
fn package_json_step(mut bin: JsObject<Option<String>>) -> BTreeMap<String, String> {
    for key in bin.keys() {
        let Some(value) = bin.get(&key).cloned() else {
            continue;
        };
        let Some(value) = value else {
            bin.delete(&key);
            continue;
        };
        let base = basename(&secure_and_unixify(&key)).to_string();
        if base.is_empty() {
            bin.delete(&key);
            continue;
        }
        let target = secure_and_unixify(&value);
        if target.is_empty() {
            bin.delete(&key);
            continue;
        }
        if base != key {
            bin.delete(&key);
        }
        bin.assign(base, Some(target));
    }
    bin.members
        .into_iter()
        .filter_map(|(command, target)| target.map(|target| (command, target)))
        .collect()
}

/// A registry version's `bin`, normalized as npm normalizes a manifest it
/// picks (the module doc): command → target, empty when it declares none.
///
/// # Errors
///
/// An array `bin` with an element that isn't a string (npm fails the
/// install on it), as a detail naming the element.
pub fn registry_bins(name: &str, bin: Option<&Json>) -> Result<BTreeMap<String, String>, String> {
    let orig = match bin.map_or(Shape::Nothing, shape_of_json) {
        Shape::Nothing => return Ok(BTreeMap::new()),
        Shape::Text(path) => {
            let mut object = JsObject::default();
            object.set(name.to_string(), Some(path.to_string()));
            object
        }
        Shape::List(items) => from_list(items)?,
        Shape::Object(object) => object,
    };
    let clean = pick_manifest_step(&orig);
    let mut step2 = JsObject::default();
    for (key, value) in clean.members {
        step2.set(key, Some(value));
    }
    Ok(package_json_step(step2))
}

/// A root `package.json`'s `bin`, normalized as npm normalizes the root
/// (step 2 of the module doc alone): command → target.
///
/// A string `bin` needs `name` (a JS-truthy one), else it is dropped.
/// `bin` is read in its document's order, which decides what two keys
/// normalizing to one command leave.
///
/// # Errors
///
/// An array `bin` with an element that isn't a string (the module doc:
/// npm reads the whole `package.json` as `{}` instead).
pub fn root_bins(
    name: Option<&str>,
    bin: Option<&Json>,
) -> Result<BTreeMap<String, String>, String> {
    let object = match bin.map_or(Shape::Nothing, shape_of_json) {
        Shape::Nothing => return Ok(BTreeMap::new()),
        Shape::Text(path) => match name.filter(|n| !n.is_empty()) {
            None => return Ok(BTreeMap::new()),
            Some(name) => {
                let mut object = JsObject::default();
                object.set(name.to_string(), Some(path.to_string()));
                object
            }
        },
        Shape::List(items) => from_list(items)?,
        Shape::Object(object) => object,
    };
    Ok(package_json_step(object))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn registry(name: &str, bin: serde_json::Value) -> BTreeMap<String, String> {
        let json: Json = serde_json::from_value(bin).unwrap();
        registry_bins(name, Some(&json)).unwrap()
    }

    fn registry_text(name: &str, bin: &str) -> BTreeMap<String, String> {
        let json: Json = serde_json::from_str(bin).unwrap();
        registry_bins(name, Some(&json)).unwrap()
    }

    fn root_text(name: Option<&str>, bin: &str) -> BTreeMap<String, String> {
        let json: Json = serde_json::from_str(bin).unwrap();
        root_bins(name, Some(&json)).unwrap()
    }

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    // Each expectation below was read against npm 12.2.1's two normalizers
    // (npm-normalize-package-bin 6.0.0 then `@npmcli/package-json` 7's
    // `normalizePackageBin`), run in node over the same input.

    /// A string `bin` is `{<name>: bin}`; a scoped name's command is the
    /// part after the scope.
    #[test]
    fn a_string_bin_is_named_for_the_package() {
        assert_eq!(
            registry("vite", json!("bin/vite.js")),
            map(&[("vite", "bin/vite.js")])
        );
        assert_eq!(
            registry("@scope/tool", json!("./cli.js")),
            map(&[("tool", "cli.js")])
        );
        // An empty string declares nothing.
        assert!(registry("a", json!("")).is_empty());
    }

    /// An array `bin` is `{basename(path): path}`.
    #[test]
    fn an_array_bin_is_keyed_by_each_paths_basename() {
        assert_eq!(
            registry("a", json!(["./bin/x.js", "lib/y"])),
            map(&[("x.js", "bin/x.js"), ("y", "lib/y")])
        );
        assert!(registry("a", json!([])).is_empty());
        // A backslash isn't a separator to the array step's basename; the
        // key step reads it as one.
        assert_eq!(registry("a", json!(["bin\\z"])), map(&[("z", "bin/z")]));
    }

    /// An array element that isn't a string fails npm's install.
    #[test]
    fn an_array_bin_with_a_non_string_element_refuses() {
        let json: Json = serde_json::from_value(json!(["x", 1])).unwrap();
        assert_eq!(
            registry_bins("a", Some(&json)).unwrap_err(),
            "bin[1] is not a string (a number)"
        );
    }

    /// The command is the basename of the key, `\` and `:` read as `/`;
    /// one that resolves to nothing is dropped.
    #[test]
    fn a_command_is_the_basename_of_its_key() {
        assert_eq!(
            registry(
                "a",
                json!({"@s/x": "x.js", "a\\b": "b.js", "c:d": "d.js", "e/": "e.js", "../f": "f.js"})
            ),
            map(&[
                ("x", "x.js"),
                ("b", "b.js"),
                ("d", "d.js"),
                ("e", "e.js"),
                ("f", "f.js")
            ])
        );
        for key in ["", ".", "..", "/", "a/..", "x/."] {
            let mut bin = serde_json::Map::new();
            bin.insert(key.to_string(), json!("t.js"));
            let got = registry("a", serde_json::Value::Object(bin));
            // `a/..` and `x/.` keep their basename (`..`, `.`), which
            // resolves to nothing.
            assert!(got.is_empty(), "{key:?}: {got:?}");
        }
    }

    /// The target is the path resolved against the package root, less its
    /// leading `/`: `./`, `.`, `..` and repeated `/` go, a trailing `/`
    /// stays, `\` and `:` read as `/`.
    #[test]
    fn a_target_is_resolved_against_the_package_root() {
        for (target, want) in [
            ("./bin/vite.js", "bin/vite.js"),
            ("bin/vite.js", "bin/vite.js"),
            ("/abs/x", "abs/x"),
            ("../../etc/passwd", "etc/passwd"),
            ("a/./b//c", "a/b/c"),
            ("a/b/../c", "a/c"),
            ("bin\\win.js", "bin/win.js"),
            ("C:\\x", "C/x"),
            ("dir/", "dir/"),
            ("./dir/.", "dir"),
        ] {
            assert_eq!(
                registry("a", json!({ "c": target })),
                map(&[("c", want)]),
                "{target}"
            );
        }
    }

    /// A pair whose target resolves to nothing, or isn't a string, is
    /// dropped, and a `bin` left empty declares nothing.
    #[test]
    fn an_empty_or_non_string_target_is_dropped() {
        for target in [
            json!(""),
            json!("."),
            json!("/"),
            json!(".."),
            json!("a/.."),
            json!(1),
            json!(null),
        ] {
            assert!(
                registry("a", json!({ "c": target, })).is_empty(),
                "{target}"
            );
        }
        assert_eq!(
            registry("a", json!({"c": "", "d": "d.js"})),
            map(&[("d", "d.js")])
        );
        for bin in [
            json!(null),
            json!(true),
            json!(false),
            json!(0),
            json!(7),
            json!({}),
        ] {
            assert!(registry("a", bin.clone()).is_empty(), "{bin}");
        }
        assert!(registry_bins("a", None).unwrap().is_empty());
    }

    /// Step 1 takes `a:b` as one name, so `a:b/..` resolves to nothing
    /// there; reading the `:` first would leave `a`.
    #[test]
    fn a_colon_is_read_after_the_first_resolve() {
        assert!(registry("a", json!({"c": "a:b/.."})).is_empty());
        assert_eq!(registry("a", json!({"c": "a:b"})), map(&[("c", "a/b")]));
        assert_eq!(registry("a", json!({"c": "..:x"})), map(&[("c", "x")]));
    }

    /// Two keys with one command: the later in JS's key order wins, and an
    /// array-index key comes before the rest whatever the document order.
    #[test]
    fn a_repeated_command_keeps_the_later_keys_target() {
        assert_eq!(
            registry_text("a", r#"{"x/c": "1.js", "y/c": "2.js"}"#),
            map(&[("c", "2.js")])
        );
        assert_eq!(
            registry_text("a", r#"{"y/c": "2.js", "x/c": "1.js"}"#),
            map(&[("c", "1.js")])
        );
        // `7` sorts first, so `x/7` (later) wins over it.
        assert_eq!(
            registry_text("a", r#"{"x/7": "late.js", "7": "early.js"}"#),
            map(&[("7", "late.js")])
        );
        // `JSON.parse`: a repeated key keeps its first place and its last
        // value.
        assert_eq!(
            registry_text("a", r#"{"c": "1.js", "z/c": "2.js", "c": "3.js"}"#),
            map(&[("c", "2.js")])
        );
        assert_eq!(
            registry_text("a", r#"{"07": "a.js", "x/07": "b.js"}"#),
            map(&[("07", "b.js")])
        );
    }

    /// The root's step edits the object as it walks it: a renamed key's
    /// target lands on the command already there, whose own later turn
    /// keeps it; from the registry, step 1's new object takes the later
    /// key's. In the document's order, not the keys' sorted one.
    #[test]
    fn a_root_bin_is_walked_in_document_order() {
        assert_eq!(
            registry_text("a", r#"{"a\\c": "1.js", "c": "2.js"}"#),
            map(&[("c", "2.js")])
        );
        assert_eq!(
            root_text(None, r#"{"a\\c": "1.js", "c": "2.js"}"#),
            map(&[("c", "1.js")])
        );
        assert_eq!(
            root_text(None, r#"{"c": "2.js", "a\\c": "1.js"}"#),
            map(&[("c", "1.js")])
        );
        assert_eq!(
            root_text(None, r#"{"z/c": "1.js", "a/c": "2.js"}"#),
            map(&[("c", "2.js")])
        );
        assert_eq!(
            root_text(None, r#"{"a/c": "2.js", "z/c": "1.js"}"#),
            map(&[("c", "1.js")])
        );
    }

    /// Assigning `__proto__` into a plain object sets its prototype, so a
    /// command that normalizes to `__proto__` is dropped; a root `bin`'s
    /// own `__proto__` key, defined by `JSON.parse`, is kept and takes
    /// what is assigned to it.
    #[test]
    fn a_proto_command_is_dropped_unless_the_root_declares_it() {
        assert!(registry_text("p", r#"{"__proto__": "x.js"}"#).is_empty());
        assert!(registry_text("p", r#"{"a/__proto__": "x.js"}"#).is_empty());
        assert!(registry_text("__proto__", r#""x.js""#).is_empty());
        assert_eq!(
            registry_text("x-y", r#"["c", "acC::C:", ".\\::__proto__//."]"#),
            map(&[("c", "c"), ("C", "acC/C/")])
        );
        assert_eq!(
            registry_text("a", r#"["~", "/:a..:x..\\", "07..:x\\\\__proto__"]"#),
            map(&[("~", "~"), ("x..", "a../x../")])
        );
        assert_eq!(
            root_text(Some("p"), r#"{"__proto__": "x.js"}"#),
            map(&[("__proto__", "x.js")])
        );
        assert!(root_text(None, r#"{"C:__proto__": "C:"}"#).is_empty());
        assert!(root_text(None, r#"["a/__proto__"]"#).is_empty());
        assert_eq!(
            root_text(
                Some("x-y"),
                r#"{"bin:a:07c": "__proto__bin\\", "x.js\\toString": "C:\\.", "__proto__": "\\..:x//", ":toString//:/": {}}"#
            ),
            map(&[
                ("__proto__", "x/"),
                ("07c", "__proto__bin/"),
                ("toString", "C")
            ])
        );
    }

    /// A root `package.json` takes step 2 alone: a string `bin` needs a
    /// name, and a `:` is read before resolving.
    #[test]
    fn a_root_bin_takes_the_package_json_step_alone() {
        let root = |name: Option<&str>, bin: serde_json::Value| {
            let bin: Json = serde_json::from_value(bin).unwrap();
            root_bins(name, Some(&bin)).unwrap()
        };
        assert_eq!(root(Some("@s/t"), json!("./t.js")), map(&[("t", "t.js")]));
        assert!(root(None, json!("./t.js")).is_empty());
        assert!(root(Some(""), json!("./t.js")).is_empty());
        assert_eq!(root(None, json!(["./b/x"])), map(&[("x", "b/x")]));
        assert_eq!(root(None, json!({"c": "a:b/.."})), map(&[("c", "a")]));
        assert_eq!(
            root(None, json!({"a/c": "./c.js", "d": 1})),
            map(&[("c", "c.js")])
        );
        assert!(root(None, json!(5)).is_empty());
        assert_eq!(
            root_bins(None, Some(&Json::Array(vec![Json::Bool(true)]))).unwrap_err(),
            "bin[0] is not a string (a boolean)"
        );
    }
}
