//! The `package-lock.json` projection: the root entry and the formatting
//! against npm's own bytes, a fixture graph's entries, and the refusals.

use fuz_package::place;

use super::*;
use crate::resolve::package_lock::{name_from_folder, project_package_lock, record_package_lock};
use crate::resolve::{FuziLock, write_fuzi_lock};

/// A graph with no packages: the projection is the root alone.
async fn empty() -> NpmResolution {
    resolved(&json!({}), &[]).await
}

fn project(
    resolution: &NpmResolution,
    package_json: &str,
    folder: &str,
) -> Result<String, FuziError> {
    let tree = place(resolution);
    project_package_lock(resolution, &tree, package_json.as_bytes(), folder)
        .map(|bytes| String::from_utf8(bytes).unwrap())
}

/// Each `package.json` with no dependencies, and the lock npm 12.2.1's
/// `npm install --package-lock-only` writes for it in a folder named
/// `proj`, byte for byte: the root entry's normalization (`license`'s
/// type, `funding`'s url, `bin`, an install script, empty and falsy
/// fields left out but an empty `devDependencies`, a JS number), the
/// folder's name with no `name`, `requires` always, and the indent and
/// line ending read from `package.json` (tabs and CRLF, a BOM, a blank
/// line, a single-line file, `{}`).
#[tokio::test]
async fn the_root_entry_and_formatting_are_npms() {
    let resolution = empty().await;
    for (package_json, npm) in [
        (
            "{\r\n\t\"name\": \"@s/tool\",\r\n\t\"version\": \"1.2.3\",\r\n\t\"description\": \"x\",\r\n\t\"license\": {\"type\": \"MIT\", \"url\": \"https://x\"},\r\n\t\"funding\": \"https://example.com/fund\",\r\n\t\"engines\": {\"node\": \">=20\", \"npm\": \"*\"},\r\n\t\"bin\": \"./cli.js\",\r\n\t\"scripts\": {\"postinstall\": \"node x\", \"test\": 1},\r\n\t\"os\": \"linux\",\r\n\t\"cpu\": [],\r\n\t\"deprecated\": 1500.0,\r\n\t\"acceptDependencies\": {},\r\n\t\"devDependencies\": {},\r\n\t\"peerDependenciesMeta\": {\"a\": {\"optional\": true}},\r\n\t\"bundleDependencies\": false,\r\n\t\"private\": true\r\n}\r\n",
            "{\r\n\t\"name\": \"@s/tool\",\r\n\t\"version\": \"1.2.3\",\r\n\t\"lockfileVersion\": 3,\r\n\t\"requires\": true,\r\n\t\"packages\": {\r\n\t\t\"\": {\r\n\t\t\t\"name\": \"@s/tool\",\r\n\t\t\t\"version\": \"1.2.3\",\r\n\t\t\t\"deprecated\": 1500,\r\n\t\t\t\"hasInstallScript\": true,\r\n\t\t\t\"license\": \"MIT\",\r\n\t\t\t\"os\": \"linux\",\r\n\t\t\t\"bin\": {\r\n\t\t\t\t\"tool\": \"cli.js\"\r\n\t\t\t},\r\n\t\t\t\"devDependencies\": {},\r\n\t\t\t\"engines\": {\r\n\t\t\t\t\"node\": \">=20\",\r\n\t\t\t\t\"npm\": \"*\"\r\n\t\t\t},\r\n\t\t\t\"funding\": {\r\n\t\t\t\t\"url\": \"https://example.com/fund\"\r\n\t\t\t},\r\n\t\t\t\"peerDependenciesMeta\": {\r\n\t\t\t\t\"a\": {\r\n\t\t\t\t\t\"optional\": true\r\n\t\t\t\t}\r\n\t\t\t}\r\n\t\t}\r\n\t}\r\n}\r\n",
        ),
        (
            "{\"name\":\"a\",\"bin\":{\"x/y\":\"./b/y.js\",\"z\":\"\",\"w\":5},\"license\":\"ISC\",\"libc\":[\"glibc\"],\"hasInstallScript\":\"yes\"}",
            "{\n  \"name\": \"a\",\n  \"lockfileVersion\": 3,\n  \"requires\": true,\n  \"packages\": {\n    \"\": {\n      \"name\": \"a\",\n      \"hasInstallScript\": true,\n      \"libc\": [\n        \"glibc\"\n      ],\n      \"license\": \"ISC\",\n      \"bin\": {\n        \"y\": \"b/y.js\"\n      }\n    }\n  }\n}\n",
        ),
        (
            "{\n    \"version\": \"0.0.1\",\n    \"funding\": {\"type\": \"x\", \"url\": \"u\"},\n    \"license\": {\"url\": \"no-type\"},\n    \"engines\": \"node >= 4\",\n    \"bin\": [\"./bin/a\", \"c\\\\d\"]\n}\n",
            "{\n    \"name\": \"proj\",\n    \"version\": \"0.0.1\",\n    \"lockfileVersion\": 3,\n    \"requires\": true,\n    \"packages\": {\n        \"\": {\n            \"version\": \"0.0.1\",\n            \"engines\": \"node >= 4\",\n            \"bin\": {\n                \"a\": \"bin/a\",\n                \"d\": \"c/d\"\n            },\n            \"funding\": {\n                \"type\": \"x\",\n                \"url\": \"u\"\n            },\n            \"license\": {\n                \"url\": \"no-type\"\n            }\n        }\n    }\n}\n",
        ),
        (
            "{}",
            "{\n  \"name\": \"proj\",\n  \"lockfileVersion\": 3,\n  \"requires\": true,\n  \"packages\": {}\n}\n",
        ),
        (
            "\u{feff}{\n\n  \"name\": \"b\",\n  \"version\": \"\",\n  \"scripts\": \"nope\",\n  \"deprecated\": true,\n  \"bundledDependencies\": []\n}\n",
            "{\n\n  \"name\": \"b\",\n\n  \"lockfileVersion\": 3,\n\n  \"requires\": true,\n\n  \"packages\": {\n\n    \"\": {\n\n      \"name\": \"b\",\n\n      \"deprecated\": true\n\n    }\n\n  }\n\n}\n\n",
        ),
        (
            "  {\n \t \"name\": \"c\", \"bin\": \"x.js\", \"cpu\": [\"x64\", \"!arm\"], \"funding\": [{\"url\": \"a\"}, \"b\"]}",
            "{\n \t \"name\": \"c\",\n \t \"lockfileVersion\": 3,\n \t \"requires\": true,\n \t \"packages\": {\n \t  \t \"\": {\n \t  \t  \t \"name\": \"c\",\n \t  \t  \t \"cpu\": [\n \t  \t  \t  \t \"x64\",\n \t  \t  \t  \t \"!arm\"\n \t  \t  \t ],\n \t  \t  \t \"funding\": [\n \t  \t  \t  \t {\n \t  \t  \t  \t  \t \"url\": \"a\"\n \t  \t  \t  \t },\n \t  \t  \t  \t \"b\"\n \t  \t  \t ],\n \t  \t  \t \"bin\": {\n \t  \t  \t  \t \"c\": \"x.js\"\n \t  \t  \t }\n \t  \t }\n \t }\n}\n",
        ),
    ] {
        assert_eq!(
            project(&resolution, package_json, "proj").unwrap(),
            npm,
            "{package_json}"
        );
    }
}

/// A fixture graph's projection.
async fn fixture() -> (NpmResolution, String, Value) {
    let manifest = json!({
        "name": "proj-x",
        "version": "0.1.0",
        "dependencies": {
            "minimatch": "^10.0.0", "typescript": "^5.0.0",
            "@rolldown/binding-linux-x64-gnu": "^1.5.0"
        },
        "optionalDependencies": {"@rolldown/binding-linux-x64-gnu": "^1.5.0"},
        "devDependencies": {"postcss-load-config": "^6.0.0"},
        "fuz": {"cooldown": {"days": 0}}
    });
    let docs = [
        Doc::new("minimatch")
            .signed(
                "10.2.6",
                json!({
                    "bin": "./bin/mm.js",
                    "engines": {"node": "20 || >=22", "weight": 1.50},
                    "deprecated": "use 11",
                    "dependencies": {"yaml": "^2.9.0"},
                    "optionalDependencies": {"yaml": "^2.9.0"}
                }),
            )
            .latest("10.2.6"),
        Doc::new("typescript")
            .signed(
                "5.9.3",
                json!({
                    "bin": {"tsc": "./bin/tsc", "tsserver": "bin/tsserver"},
                    "engines": {"node": ">=14.17"},
                    "hasInstallScript": true
                }),
            )
            .latest("5.9.3"),
        Doc::new("@rolldown/binding-linux-x64-gnu")
            .signed(
                "1.5.1",
                json!({"os": ["linux"], "cpu": ["x64"], "libc": ["glibc"]}),
            )
            .latest("1.5.1"),
        Doc::new("postcss-load-config")
            .signed(
                "6.0.1",
                json!({
                    "peerDependencies": {"typescript": ">=5 <6"},
                    "peerDependenciesMeta": {"jiti": {"optional": true}}
                }),
            )
            .latest("6.0.1"),
        Doc::new("yaml")
            .signed("2.9.1", json!({"deprecated": true}))
            .latest("2.9.1"),
    ];
    let resolution = resolved(&manifest, &docs).await;
    let text = project(
        &resolution,
        &serde_json::to_string_pretty(&manifest).unwrap(),
        "ignored",
    )
    .unwrap();
    (resolution, text, manifest)
}

/// Every placed copy's entry: `resolved` and `integrity`, the flags
/// (`optional` for the platform binding and the optional dependency, `dev`
/// for the dev dependency), `os` / `cpu` / `libc`, `bin` (normalized from
/// the registry's `./bin/mm.js` and the string form), `engines` (a JS
/// number), `deprecated` (a message or `true`), `hasInstallScript`, the
/// maps as declared (`yaml` only optional; the root's binding only in
/// `optionalDependencies`), `peerDependenciesMeta` whole, and no
/// `devDependencies`, `license` or `funding`.
#[tokio::test]
async fn a_fixture_graph_projects_to_npms_entries() {
    let (_, text, _) = fixture().await;
    assert_eq!(
        text,
        r#"{
  "name": "proj-x",
  "version": "0.1.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "proj-x",
      "version": "0.1.0",
      "dependencies": {
        "minimatch": "^10.0.0",
        "typescript": "^5.0.0"
      },
      "devDependencies": {
        "postcss-load-config": "^6.0.0"
      },
      "optionalDependencies": {
        "@rolldown/binding-linux-x64-gnu": "^1.5.0"
      }
    },
    "node_modules/@rolldown/binding-linux-x64-gnu": {
      "version": "1.5.1",
      "resolved": "https://registry.npmjs.org/@rolldown/binding-linux-x64-gnu/-/binding-linux-x64-gnu-1.5.1.tgz",
      "integrity": "sha512-yzBS3zezW2JNz2r7yaMNafe5A6bJ+Tno/ZaKPsNDF6Kocor7Km+Hom+OBOw00FwtwfFT7d0uIlT+7S8yT+D45Q==",
      "cpu": [
        "x64"
      ],
      "libc": [
        "glibc"
      ],
      "optional": true,
      "os": [
        "linux"
      ]
    },
    "node_modules/minimatch": {
      "version": "10.2.6",
      "resolved": "https://registry.npmjs.org/minimatch/-/minimatch-10.2.6.tgz",
      "integrity": "sha512-vpLQEs+VLCr1nU0BXS07maYoFwlDAH0gngQuuttxIwutDFEMHq2blX+8vpgxDdK3J1PwjCJiep77OitTZ4Ll1A==",
      "deprecated": "use 11",
      "bin": {
        "minimatch": "bin/mm.js"
      },
      "engines": {
        "node": "20 || >=22",
        "weight": 1.5
      },
      "optionalDependencies": {
        "yaml": "^2.9.0"
      }
    },
    "node_modules/postcss-load-config": {
      "version": "6.0.1",
      "resolved": "https://registry.npmjs.org/postcss-load-config/-/postcss-load-config-6.0.1.tgz",
      "integrity": "sha512-oPtTM4oerL+UXmx+93ytZVN82RrlY/wPUV8IeDxFrzIjXOLF1pN+EmKPLbubvKHT2HC20xXsCAH2Z+CKV6Oz/g==",
      "dev": true,
      "peerDependencies": {
        "typescript": ">=5 <6"
      },
      "peerDependenciesMeta": {
        "jiti": {
          "optional": true
        }
      }
    },
    "node_modules/typescript": {
      "version": "5.9.3",
      "resolved": "https://registry.npmjs.org/typescript/-/typescript-5.9.3.tgz",
      "integrity": "sha512-jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw==",
      "hasInstallScript": true,
      "bin": {
        "tsc": "bin/tsc",
        "tsserver": "bin/tsserver"
      },
      "engines": {
        "node": ">=14.17"
      }
    },
    "node_modules/yaml": {
      "version": "2.9.1",
      "resolved": "https://registry.npmjs.org/yaml/-/yaml-2.9.1.tgz",
      "integrity": "sha512-3NxN8+78OdzbT7C/WjGsyfPAtJaN3FNDsWxv7Y7mcDsT/oOmgW8BpyQQFFBnvZE3j9Y2Sdz1ULFLezL7Eb2yFw==",
      "deprecated": true,
      "optional": true
    }
  }
}
"#
    );
}

/// `fuzi.lock` and `package.json` alone: the lock written from the graph,
/// read back, derived and placed again, projects to the same bytes, and
/// the digest the lock records is theirs.
#[tokio::test]
async fn the_lock_alone_projects_to_the_same_bytes() {
    let (resolution, text, manifest) = fixture().await;
    let policy = read_policy(manifest.get("fuz")).unwrap();
    let mut lock = write_fuzi_lock(&resolution, &manifest, &policy).unwrap();
    record_package_lock(&mut lock, text.as_bytes());
    let read = FuziLock::read(&lock.to_bytes()).unwrap();
    assert_eq!(
        read.projections["package_lock_blake3"],
        fuz_crypto::ContentHash::blake3(text.as_bytes()).to_hex()
    );
    let derived = fuz_package::derive_graph(&read).unwrap();
    let package_json = serde_json::to_string_pretty(&manifest).unwrap();
    let again = project(&derived, &package_json, "ignored").unwrap();
    let first = text;
    assert_eq!(again, first);
}

/// A package that bundles dependencies and whose children were never read
/// from its tarball (`read_bundles`, before the lock is written) refuses,
/// every copy listed, rather than project a lock without them.
#[tokio::test]
async fn an_unread_bundle_refuses() {
    let wasi = Doc::new("@tailwindcss/oxide-wasm32-wasi")
        .signed(
            "4.3.5",
            json!({"dependencies": {"tslib": "^2.8.1"}, "bundleDependencies": ["tslib"]}),
        )
        .latest("4.3.5");
    let resolution = resolved(
        &json!({"optionalDependencies": {"@tailwindcss/oxide-wasm32-wasi": "4.3.5"}}),
        &[wasi],
    )
    .await;
    let Err(FuziError::Refused { refusals }) = project(&resolution, "{}", "x") else {
        panic!("not refused");
    };
    assert_eq!(refusals.len(), 1);
    assert_eq!(
        refusals[0].path.as_str(),
        "node_modules/@tailwindcss/oxide-wasm32-wasi"
    );
    assert_eq!(refusals[0].reason, crate::RefuseReason::BundledUnsupported);
}

/// The root `bin` is normalized in the document's order, not the keys'
/// sorted one: of `z/c` and `a/c`, both the command `c`, the later
/// (`a/c`) wins; `a/__proto__` is dropped. A byte order mark is skipped,
/// and the indent read after it. Both are npm 12.2.1's bytes.
#[tokio::test]
async fn the_root_bin_and_a_byte_order_mark_are_read_as_npm_reads_them() {
    let resolution = empty().await;
    assert_eq!(
        project(
            &resolution,
            "{\n  \"name\": \"p\",\n  \"version\": \"1.0.0\",\n  \"bin\": {\"z/c\": \"1.js\", \"a/c\": \"2.js\", \"a/__proto__\": \"3.js\"}\n}\n",
            "proj"
        )
        .unwrap(),
        r#"{
  "name": "p",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "p",
      "version": "1.0.0",
      "bin": {
        "c": "2.js"
      }
    }
  }
}
"#
    );
    assert_eq!(
        project(
            &resolution,
            "\u{feff}{\n\t\"name\": \"bo\",\n\t\"version\": \"1.0.0\"\n}\n",
            "proj"
        )
        .unwrap(),
        "{\n\t\"name\": \"bo\",\n\t\"version\": \"1.0.0\",\n\t\"lockfileVersion\": 3,\n\t\"requires\": true,\n\t\"packages\": {\n\t\t\"\": {\n\t\t\t\"name\": \"bo\",\n\t\t\t\"version\": \"1.0.0\"\n\t\t}\n\t}\n}\n"
    );
}

/// npm's writer never writes a `__proto__` key (json-stringify-nice
/// rebuilds each object by assignment): a root `bin` that keeps its own
/// `__proto__`, one named for a package called `__proto__`, and an
/// `engines` key. An object left keyless is still written, as `{}`. Each
/// `package.json` and npm 12.2.1's lock for it.
#[tokio::test]
async fn a_proto_key_is_never_written() {
    let resolution = empty().await;
    for (package_json, want) in [
        (
            r#"{
  "name": "p",
  "version": "1.0.0",
  "bin": {"__proto__": "x.js", "c": "c.js"}
}
"#,
            r#"{
  "name": "p",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "p",
      "version": "1.0.0",
      "bin": {
        "c": "c.js"
      }
    }
  }
}
"#,
        ),
        (
            r#"{
  "name": "p",
  "version": "1.0.0",
  "bin": {"__proto__": "x.js"}
}
"#,
            r#"{
  "name": "p",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "p",
      "version": "1.0.0",
      "bin": {}
    }
  }
}
"#,
        ),
        (
            r#"{
  "name": "__proto__",
  "version": "1.0.0",
  "bin": "x.js"
}
"#,
            r#"{
  "name": "__proto__",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "__proto__",
      "version": "1.0.0",
      "bin": {}
    }
  }
}
"#,
        ),
        (
            r#"{
  "name": "p",
  "version": "1.0.0",
  "engines": {"__proto__": "1", "node": "2"}
}
"#,
            r#"{
  "name": "p",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "p",
      "version": "1.0.0",
      "engines": {
        "node": "2"
      }
    }
  }
}
"#,
        ),
    ] {
        assert_eq!(
            project(&resolution, package_json, "proj").unwrap(),
            want,
            "{package_json}"
        );
    }
}

/// What the root can't be projected from: a `bin` npm globs from
/// `directories.bin`, root bundling, an array `bin` with a non-string
/// element (npm reads the whole `package.json` as `{}`), and a
/// `package.json` that isn't an object.
#[tokio::test]
async fn root_shapes_the_projection_does_not_model_refuse() {
    let resolution = empty().await;
    let refusal = |package_json: &str| match project(&resolution, package_json, "x") {
        Ok(text) => panic!("projected {text}"),
        Err(e) => (e.kind(), e.to_string()),
    };
    assert_eq!(
        refusal(r#"{"directories": {"bin": "./bin"}}"#),
        (
            "unmodeled_field",
            "package.json declares \"directories.bin\" without \"bin\", which fuzi does not model — declare \"bin\", or install with npm".to_string()
        )
    );
    // With a `bin`, `directories.bin` is never read.
    assert!(
        project(
            &resolution,
            r#"{"name": "a", "bin": "x.js", "directories": {"bin": "./bin"}}"#,
            "x"
        )
        .is_ok()
    );
    assert_eq!(
        refusal(r#"{"bundleDependencies": ["a"]}"#).0,
        "unmodeled_field"
    );
    assert!(
        refusal(r#"{"bundledDependencies": true, "dependencies": {"a": "1"}}"#)
            .1
            .contains("\"bundledDependencies\"")
    );
    // An empty bundle list bundles nothing.
    assert!(project(&resolution, r#"{"bundleDependencies": {}}"#, "x").is_ok());
    assert_eq!(
        refusal(r#"{"bin": ["x", 1]}"#),
        (
            "lockfile",
            "package.json \"bin\" is invalid: bin[1] is not a string (a number)".to_string()
        )
    );
    assert_eq!(refusal("[]").1, "package.json is not a JSON object");
    assert!(refusal("{").1.starts_with("package.json is not valid JSON"));
}

#[test]
fn a_folders_name_is_npms() {
    assert_eq!(name_from_folder(Path::new("/w/proj")), "proj");
    assert_eq!(name_from_folder(Path::new("/w/@s/proj")), "@s/proj");
}
