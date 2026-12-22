//! Source census: no SQL in a crate's `src` answers with a star.
//!
//! A statement's rows are projected through its table's `*_COLUMNS`, since a
//! `SELECT *` or a `RETURNING *` carries a dropped or a leftover column
//! without a word. A star directly inside a CTE
//! (`WITH updated AS (UPDATE … RETURNING *)`) is allowed: the statement around
//! it names what it answers. One inside any other parenthesis is not, a
//! call's among them.
//!
//! What it can't see: a star built at run time, and one that isn't first in
//! its list. Whole comment lines are left out. `fuz_app` holds the TS spine to
//! the same rule (`src/test/sql_star_census.test.ts`).

#![expect(
    clippy::unwrap_used,
    reason = "a tree this can't read fails the test by panicking"
)]

use std::fs;
use std::path::{Path, PathBuf};

/// The line of each star `source` answers with.
fn find_stars(source: &str) -> Vec<usize> {
    // each comment line blanked, so line numbers hold
    let code: String = source
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                "\n".to_owned()
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    let mut lines = Vec::new();
    for keyword in ["SELECT", "RETURNING"] {
        for (at, _) in code.match_indices(keyword) {
            let rest = code[at + keyword.len()..].trim_start();
            let rest = rest.strip_prefix("DISTINCT").map_or(rest, str::trim_start);
            // `c.*` as `*`
            let rest = rest
                .split_once('.')
                .filter(|(alias, _)| {
                    !alias.is_empty() && alias.chars().all(|c| c.is_alphanumeric() || c == '_')
                })
                .map_or(rest, |(_, after)| after);
            if rest.starts_with('*') && !is_in_cte(&code[..at]) {
                lines.push(code[..at].matches('\n').count() + 1);
            }
        }
    }
    lines
}

/// Whether the nearest parenthesis `before` leaves open opens a CTE.
fn is_in_cte(before: &str) -> bool {
    let mut closed = 0_usize;
    for (at, c) in before.char_indices().rev() {
        match c {
            ')' => closed += 1,
            '(' if closed > 0 => closed -= 1,
            '(' => {
                let opener = before[..at].trim_end();
                let opener = opener
                    .strip_suffix("MATERIALIZED")
                    .map_or(opener, str::trim_end);
                let opener = opener.strip_suffix("NOT").map_or(opener, str::trim_end);
                return opener.ends_with(" AS");
            }
            _ => {}
        }
    }
    false
}

/// Every `.rs` file beneath `dir`.
fn rust_files(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, into);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            into.push(path);
        }
    }
}

#[test]
fn no_statement_answers_with_a_star() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for entry in fs::read_dir(crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    assert!(!files.is_empty(), "no source found: this checks nothing");
    let found: Vec<String> = files
        .iter()
        .flat_map(|file| {
            find_stars(&fs::read_to_string(file).unwrap())
                .into_iter()
                .map(move |line| format!("{}:{line}", file.display()))
        })
        .collect();
    assert!(
        found.is_empty(),
        "project the table's `*_COLUMNS` instead:\n{}",
        found.join("\n")
    );
}

#[test]
fn a_star_is_found_where_a_statement_answers_with_it_and_allowed_in_a_cte() {
    for sql in [
        "query(\"SELECT * FROM cell\")",
        "query(\"SELECT DISTINCT * FROM cell\")",
        "query(\"SELECT c.* FROM cell c\")",
        "query(\"UPDATE cell SET a = lower($1)\n RETURNING *\")",
        "query(\"WITH u AS (UPDATE cell SET a = 1 RETURNING id) SELECT * FROM u\")",
        "query(\"SELECT id FROM (SELECT * FROM cell) c\")",
    ] {
        assert_eq!(find_stars(sql).len(), 1, "{sql}");
    }
    for sql in [
        "query(\"WITH u AS (UPDATE cell SET a = lower($1) RETURNING *) SELECT u.id FROM u\")",
        "query(\"WITH u AS NOT MATERIALIZED (SELECT * FROM cell) SELECT u.id FROM u\")",
        "query(\"SELECT count(*) FROM cell\")",
        "// a `SELECT * FROM cell` would carry a dropped column",
    ] {
        assert!(find_stars(sql).is_empty(), "{sql}");
    }
}
