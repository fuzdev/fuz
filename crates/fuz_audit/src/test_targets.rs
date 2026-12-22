//! The test-target pass: every integration test a workspace holds runs where it
//! should.
//!
//! - **No orphan file.** Every `tests/*.rs` file of a member, and every
//!   directory of `tests/` holding a `mod.rs`, is a test target or a module
//!   that a target beside it declares. Cargo makes each file a target unless
//!   the crate sets `autotests = false`, as one whose tests share a binary
//!   does; there, a file no `mod` line names compiles nowhere, so its tests
//!   stop running with nothing to say so.
//! - **The `PostgreSQL` leg.** The `cargo test` command in [`WORKFLOW`] that runs
//!   `--include-ignored` names with `-p` exactly the members that dev-depend on
//!   `fuz_testing`, whose tests open a database. One missing from the list
//!   leaves the job green while its tests never meet `PostgreSQL`, and its
//!   `postgres-only:` tests never run at all. A workspace with no such file has
//!   no leg to hold, which the output says.
//!
//! `mod` lines are read as text, at the start of a line, and one under a
//! `#[cfg(…)]` or a `#[path = …]` declares nothing here. A crate that opens a
//! test database through a normal dependency on `fuz_testing` (a `testing_*`
//! binary) isn't seen as having database tests.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{AuditError, workspace_member_ids};

/// The workflow holding the `PostgreSQL` leg, relative to the workspace root.
pub const WORKFLOW: &str = ".github/workflows/check.yml";

/// The crate whose dev-dependency marks a member as having database tests.
const DB_TESTING_CRATE: &str = "fuz_testing";

/// One rule of the pass broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestTargetViolation {
    /// A file under `tests/` that no test target is or declares.
    Orphan {
        /// The member.
        package: String,
        /// The module name a `mod` line would give it.
        module: String,
    },
    /// The `PostgreSQL` leg's `-p` list isn't the members with database tests.
    PostgresLeg {
        /// Members with database tests that the list leaves out.
        missing: Vec<String>,
        /// Names in the list with no database tests.
        extra: Vec<String>,
    },
}

impl fmt::Display for TestTargetViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Orphan { package, module } => write!(
                f,
                "{package}: no test target is or declares `tests/{module}`, so its tests never \
                 run — add `mod {module};` to the crate's `tests/main.rs`"
            ),
            Self::PostgresLeg { missing, extra } => {
                write!(
                    f,
                    "{WORKFLOW}: the `-p` list of the `cargo test … --include-ignored` step isn't \
                     the crates that dev-depend on `{DB_TESTING_CRATE}`"
                )?;
                if !missing.is_empty() {
                    write!(f, "; missing: {}", missing.join(", "))?;
                }
                if !extra.is_empty() {
                    write!(f, "; no database tests: {}", extra.join(", "))?;
                }
                Ok(())
            }
        }
    }
}

/// What the pass checked, and what it found.
#[derive(Debug, Clone, Default)]
pub struct TestTargetsReport {
    /// Files and directories under the members' `tests/` checked.
    pub files: usize,
    /// The members with database tests.
    pub db_crates: Vec<String>,
    /// Whether the workspace has [`WORKFLOW`].
    pub has_workflow: bool,
    /// Every rule broken.
    pub violations: Vec<TestTargetViolation>,
}

impl TestTargetsReport {
    /// `true` when no rule is broken.
    pub const fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }
}

/// The modules `source` declares on lines of their own, but for one under a
/// `cfg` or a `path`.
fn declared_modules(source: &str) -> BTreeSet<&str> {
    let mut names = BTreeSet::new();
    let mut elsewhere = false;
    for line in source.lines() {
        if line.starts_with("#[") {
            elsewhere |= line.starts_with("#[cfg(") || line.starts_with("#[path");
            continue;
        }
        if let Some(name) = line
            .strip_prefix("pub ")
            .unwrap_or(line)
            .strip_prefix("mod ")
            .and_then(|rest| rest.strip_suffix(';'))
            && !elsewhere
        {
            names.insert(name);
        }
        elsewhere = false;
    }
    names
}

/// The `-p` names of each `cargo test` command in `workflow` that runs
/// `--include-ignored`. A command may be folded over several lines.
fn postgres_leg(workflow: &str) -> BTreeSet<String> {
    let text: Vec<&str> = workflow
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect();
    let text = text.join("\n");
    let mut names = BTreeSet::new();
    for command in text.split("cargo test").skip(1) {
        // up to the next step
        let command = command.split("\n      - ").next().unwrap_or(command);
        let words: Vec<&str> = command
            .split_whitespace()
            .map(|word| word.trim_matches(['\'', '"']))
            .collect();
        if words.contains(&"--include-ignored") {
            names.extend(
                words
                    .windows(2)
                    .filter(|pair| pair[0] == "-p")
                    .map(|pair| pair[1].to_owned()),
            );
        }
    }
    names
}

/// The module names of what `tests` holds that a target must be or declare: its
/// `.rs` files, and its directories with a `mod.rs`. Each with the path a
/// target of its own would have.
fn test_modules(tests: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let entries = match fs::read_dir(tests) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut modules = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if (path.extension().is_some_and(|ext| ext == "rs") || path.join("mod.rs").is_file())
            && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
        {
            modules.push((stem.to_owned(), path));
        }
    }
    modules.sort();
    Ok(modules)
}

fn read(path: &Path) -> Result<String, AuditError> {
    fs::read_to_string(path).map_err(|source| AuditError::ReadFile {
        path: path.to_owned(),
        source,
    })
}

/// `value`'s string field `key`, whose absence is the metadata's `shape`
/// unexpected.
fn field<'a>(value: &'a Value, key: &str, shape: &'static str) -> Result<&'a str, AuditError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or(AuditError::MetadataShape(shape))
}

/// Run the pass over `cargo metadata`'s output (see the module doc).
pub fn audit_test_targets(metadata: &Value) -> Result<TestTargetsReport, AuditError> {
    let root = Path::new(field(metadata, "workspace_root", "workspace_root missing")?);
    let members = workspace_member_ids(metadata)?;
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .ok_or(AuditError::MetadataShape("packages array missing"))?;
    let mut report = TestTargetsReport::default();
    let mut db_crates = BTreeSet::new();
    for package in packages {
        if !members.contains(field(package, "id", "package id missing")?) {
            continue;
        }
        let name = field(package, "name", "package name missing")?;
        let manifest = field(package, "manifest_path", "package manifest_path missing")?;

        // the crate that defines the harness tests it too
        if name == DB_TESTING_CRATE || dev_depends_on_db_testing(package) {
            db_crates.insert(name.to_owned());
        }

        let tests = Path::new(manifest).with_file_name("tests");
        let targets: Vec<&Path> = package
            .get("targets")
            .and_then(Value::as_array)
            .ok_or(AuditError::MetadataShape("package targets missing"))?
            .iter()
            .filter_map(|target| target.get("src_path").and_then(Value::as_str))
            .map(Path::new)
            .collect();
        let mut declared = BTreeSet::new();
        for target in &targets {
            if target.parent() == Some(tests.as_path()) {
                let source = read(target)?;
                declared.extend(declared_modules(&source).into_iter().map(str::to_owned));
            }
        }
        let modules = test_modules(&tests).map_err(|source| AuditError::ReadFile {
            path: tests.clone(),
            source,
        })?;
        for (module, path) in modules {
            report.files += 1;
            if !targets.contains(&path.as_path()) && !declared.contains(&module) {
                report.violations.push(TestTargetViolation::Orphan {
                    package: name.to_owned(),
                    module,
                });
            }
        }
    }

    let workflow = root.join(WORKFLOW);
    report.has_workflow = workflow.is_file();
    if report.has_workflow {
        let leg = postgres_leg(&read(&workflow)?);
        if leg != db_crates {
            report.violations.push(TestTargetViolation::PostgresLeg {
                missing: db_crates.difference(&leg).cloned().collect(),
                extra: leg.difference(&db_crates).cloned().collect(),
            });
        }
    }
    report.db_crates = db_crates.into_iter().collect();
    Ok(report)
}

/// Whether `package` declares a dev-dependency on [`DB_TESTING_CRATE`], under
/// any target and any name.
fn dev_depends_on_db_testing(package: &Value) -> bool {
    package
        .get("dependencies")
        .and_then(Value::as_array)
        .is_some_and(|deps| {
            deps.iter().any(|dep| {
                dep.get("name").and_then(Value::as_str) == Some(DB_TESTING_CRATE)
                    && dep.get("kind").and_then(Value::as_str) == Some("dev")
            })
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A workspace of one member, `server`, on disk under a directory of the
    /// test's own.
    struct Workspace {
        dir: PathBuf,
        targets: Vec<PathBuf>,
        dependencies: Value,
    }

    impl Workspace {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("fuz_audit_{name}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("server/tests")).unwrap();
            Self {
                dir,
                targets: Vec::new(),
                dependencies: json!([]),
            }
        }

        fn file(&self, path: &str, source: &str) -> PathBuf {
            let path = self.dir.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, source).unwrap();
            path
        }

        fn target(&mut self, path: &str, source: &str) {
            let path = self.file(path, source);
            self.targets.push(path);
        }

        fn violations(&self) -> Vec<TestTargetViolation> {
            let targets: Vec<Value> = self
                .targets
                .iter()
                .map(|path| json!({"kind": ["test"], "src_path": path}))
                .collect();
            audit_test_targets(&json!({
                "workspace_root": self.dir,
                "workspace_members": ["server"],
                "packages": [{
                    "id": "server",
                    "name": "server",
                    "manifest_path": self.dir.join("server/Cargo.toml"),
                    "targets": targets,
                    "dependencies": self.dependencies,
                }],
            }))
            .unwrap()
            .violations
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn orphan(module: &str) -> TestTargetViolation {
        TestTargetViolation::Orphan {
            package: "server".to_owned(),
            module: module.to_owned(),
        }
    }

    #[test]
    fn a_file_is_a_target_or_a_module_of_one() {
        let mut workspace = Workspace::new("modules");
        workspace.target("server/tests/main.rs", "mod common;\nmod declared;\n");
        workspace.target("server/tests/crash.rs", "");
        workspace.file("server/tests/declared.rs", "");
        workspace.file("server/tests/common/mod.rs", "");
        workspace.file("server/tests/fixtures/data.txt", "");
        assert_eq!(workspace.violations(), []);

        workspace.file("server/tests/forgotten.rs", "");
        workspace.file("server/tests/helpers/mod.rs", "");
        assert_eq!(
            workspace.violations(),
            [orphan("forgotten"), orphan("helpers")]
        );
    }

    #[test]
    fn a_module_behind_a_cfg_or_a_path_is_not_declared() {
        let source = "//! Docs.\n\nmod a;\n#[cfg(any())]\n#[expect(dead_code)]\nmod b;\n\
                      // mod c;\n#[macro_use]\nmod d;\n#[path = \"x.rs\"]\nmod e;\npub mod f;\n";
        assert_eq!(
            declared_modules(source).into_iter().collect::<Vec<_>>(),
            ["a", "d", "f"]
        );
    }

    #[test]
    fn the_postgres_leg_is_the_crates_with_database_tests() {
        let mut workspace = Workspace::new("leg");
        workspace.dependencies = json!([{"name": "fuz_testing", "kind": "dev", "rename": "t"}]);
        // no workflow, so no leg to hold
        assert_eq!(workspace.violations(), []);

        let leg = |missing: &[&str], extra: &[&str]| TestTargetViolation::PostgresLeg {
            missing: missing.iter().map(|&s| s.to_owned()).collect(),
            extra: extra.iter().map(|&s| s.to_owned()).collect(),
        };
        workspace.file(WORKFLOW, "      - run: cargo test --workspace\n");
        assert_eq!(workspace.violations(), [leg(&["server"], &[])]);
        workspace.file(
            WORKFLOW,
            "      - run: cargo test -p server -p other -- --include-ignored\n",
        );
        assert_eq!(workspace.violations(), [leg(&[], &["other"])]);
        workspace.file(
            WORKFLOW,
            "      - run: cargo test -p server -- --include-ignored\n",
        );
        assert_eq!(workspace.violations(), []);

        // a normal dependency has no database tests to run
        workspace.dependencies = json!([{"name": "fuz_testing", "kind": null}]);
        assert_eq!(workspace.violations(), [leg(&[], &["server"])]);
    }

    #[test]
    fn a_leg_is_read_quoted_or_folded_and_never_from_a_comment_or_a_neighbor() {
        let quoted = "        run: 'cargo test --locked -p a -- --include-ignored --skip b::'\n";
        assert_eq!(postgres_leg(quoted), BTreeSet::from(["a".to_owned()]));
        let folded = "        run: >-\n          cargo test --locked\n          -p a -p b\n          \
                      -- --include-ignored\n";
        assert_eq!(
            postgres_leg(folded),
            BTreeSet::from(["a".to_owned(), "b".to_owned()])
        );
        let neighbors = "      # cargo test -p c -- --include-ignored\n      \
                         - run: cargo test -p d\n      - run: other --include-ignored\n";
        assert_eq!(postgres_leg(neighbors), BTreeSet::new());
    }
}
