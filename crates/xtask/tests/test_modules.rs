//! Every integration test file is compiled.
//!
//! Cargo finds a crate's `tests/*.rs` itself, a binary each, unless the crate
//! sets `autotests = false`, as the ones whose tests link the spine and pglet
//! do: they declare one binary, `tests/main.rs`, with the other files as its
//! modules. There a file no `mod` names compiles nowhere, so its tests stop
//! running and nothing says so. This holds each such crate's `main.rs` to
//! name every file beside it. The other way round, a `mod` with no file, is a
//! compile error.

#![expect(
    clippy::unwrap_used,
    reason = "a tree this can't read fails the test by panicking"
)]

use std::fs;
use std::path::{Path, PathBuf};

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The modules `source` declares on lines of their own, with no `cfg` or
/// `path` above one to leave it out.
fn declared(source: &str) -> Vec<&str> {
    let mut previous = "";
    let mut names = Vec::new();
    for line in source.lines() {
        if let Some(name) = line
            .strip_prefix("mod ")
            .and_then(|rest| rest.strip_suffix(';'))
            && !previous.starts_with("#[")
        {
            names.push(name);
        }
        previous = line;
    }
    names
}

/// The `.rs` files of `tests` by stem, `main.rs` aside, and its directories
/// that hold a `mod.rs`.
fn files(tests: &Path) -> Vec<String> {
    let mut stems: Vec<String> = fs::read_dir(tests)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "rs") || path.join("mod.rs").is_file()
        })
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .filter(|stem| stem != "main")
        .collect();
    stems.sort();
    stems
}

#[test]
fn every_test_file_is_a_module_of_its_crate_s_one_binary() {
    let mut single = 0;
    let mut wrong = Vec::new();
    for entry in fs::read_dir(crates_dir()).unwrap() {
        let dir = entry.unwrap().path();
        let Ok(manifest) = fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        if !manifest.lines().any(|line| line == "autotests = false") {
            continue;
        }
        single += 1;
        let name = dir.file_name().unwrap().to_str().unwrap().to_owned();
        if !manifest.contains("\npath = \"tests/main.rs\"\n") {
            wrong.push(format!(
                "{name}: `autotests = false` and no `tests/main.rs` target"
            ));
            continue;
        }
        let main = fs::read_to_string(dir.join("tests/main.rs")).unwrap();
        let declared = declared(&main);
        for file in files(&dir.join("tests")) {
            if !declared.contains(&file.as_str()) {
                wrong.push(format!(
                    "{name}: `tests/main.rs` declares no `mod {file};`, so it never runs"
                ));
            }
        }
    }
    assert!(
        single > 0,
        "no crate sets `autotests = false`: this checks nothing"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_module_behind_an_attribute_is_not_declared() {
    let source = "//! Docs.\n\nmod a;\n#[cfg(any())]\nmod b;\n// mod c;\nmod d;\n";
    assert_eq!(declared(source), ["a", "d"]);
}
