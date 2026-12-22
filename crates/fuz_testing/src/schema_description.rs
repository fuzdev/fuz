//! The guard over a server's committed `schema_description.txt` — its whole
//! schema as PostgreSQL renders it, a line per object, where
//! `expected_schema.json` holds only column names.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a test assertion helper, so a failure panics, and the in-tests carve-out doesn't reach a library module"
)]

use std::path::Path;

use fuz_db::Pool;

/// The env var that makes [`assert_schema_description`] rewrite its file.
///
/// Set it to `1` after an intentional schema change, then review the diff. It
/// is refused where `CI` is set, since a run that rewrites what it checks
/// passes whatever the schema is.
pub const UPDATE_SCHEMA_DESCRIPTION: &str = "UPDATE_SCHEMA_DESCRIPTION";

/// What the comparison sees: one statement, one text column, a line a row.
const SCHEMA_DESCRIBE_SQL: &str = include_str!("schema_describe.sql");

/// The PostgreSQL major the committed files are written by, the one CI's
/// service runs. Another major renders some definitions its own way, which
/// would read as drift.
const POSTGRES_MAJOR: i32 = 18;

/// Assert the file at `path` is the description of `pool`'s schema, a fresh
/// bootstrap of the server's migration chain on PostgreSQL
/// ([`crate::TestingDbOptions::postgres_only`]).
///
/// It catches what the column map of
/// [`crate::assert_expected_schema_fixture`] can't: a changed type, default,
/// nullability, collation, constraint, or index, and the migrations' names and
/// order. `schema_describe.sql`, beside this module, says what a description
/// covers. Its first line describes the database's own locale, which differs
/// between machines, so the file leaves it out. It is read in UTC, since a
/// `timestamptz` constant renders in the session's time zone.
///
/// With [`UPDATE_SCHEMA_DESCRIPTION`] set to `1` it rewrites the file first.
/// A failure prints the lines that differ and the command that regenerates the
/// file, which takes the test to be in the crate's
/// `tests/schema_description.rs`.
///
/// # Panics
///
/// On a server of another major than 18, an update under `CI`, a database
/// failure, an unreadable file, or drift.
pub async fn assert_schema_description(pool: &Pool, path: &Path) {
    let update = update_requested(
        std::env::var(UPDATE_SCHEMA_DESCRIPTION).ok().as_deref(),
        std::env::var("CI").ok().as_deref(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_description_file(pool, path, update).await;
}

/// [`assert_schema_description`] with the environment read: rewrite the file
/// at `path` when `update`, then hold it to `pool`'s schema.
async fn assert_description_file(pool: &Pool, path: &Path, update: bool) {
    let live = describe_schema(pool).await;
    if update {
        std::fs::write(path, &live).expect("write the schema description");
    }
    let committed = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "read {}: {e}\nwrite it with: {}",
            path.display(),
            update_command(path)
        )
    });
    if let Some(drift) = description_drift(&committed, &live) {
        panic!(
            "{} isn't the schema a fresh bootstrap makes (- is the file's, + is the database's):\n\
             {drift}\nif the change is meant, regenerate it with: {}",
            path.display(),
            update_command(path)
        );
    }
}

/// The description of `pool`'s schema, as a committed file holds it.
async fn describe_schema(pool: &Pool) -> String {
    let mut client = pool.get().await.expect("pool.get");
    // rolled back on drop, so the pool's connection keeps its own zone
    let tx = client.transaction().await.expect("begin");
    tx.batch_execute("SET LOCAL TIME ZONE 'UTC'")
        .await
        .expect("set the time zone");
    let version_num: i32 = tx
        .query_one("SELECT current_setting('server_version_num')::int", &[])
        .await
        .expect("read server_version_num")
        .get(0);
    check_postgres_major(version_num).unwrap_or_else(|refusal| panic!("{refusal}"));
    let lines: Vec<String> = tx
        .query(SCHEMA_DESCRIBE_SQL, &[])
        .await
        .expect("describe the schema")
        .iter()
        .map(|row| row.get(0))
        .collect();
    let (environment, schema) = lines.split_first().expect("a description has lines");
    assert!(
        environment.starts_with("database "),
        "a description's first line is the database's own, not {environment:?}"
    );
    schema
        .iter()
        .fold(String::new(), |text, line| text + line + "\n")
}

/// Refuse a server of another major than [`POSTGRES_MAJOR`], from its
/// `server_version_num` (`180004` is 18.4).
fn check_postgres_major(version_num: i32) -> Result<(), String> {
    let major = version_num / 10_000;
    if major == POSTGRES_MAJOR {
        Ok(())
    } else {
        Err(format!(
            "schema descriptions are written by PostgreSQL {POSTGRES_MAJOR}, and this server is \
             PostgreSQL {major}: point {} at a PostgreSQL {POSTGRES_MAJOR} server",
            crate::FUZ_TEST_POSTGRES_URL
        ))
    }
}

/// Whether this run rewrites the file, from the values of
/// [`UPDATE_SCHEMA_DESCRIPTION`] and `CI`.
fn update_requested(update: Option<&str>, ci: Option<&str>) -> Result<bool, String> {
    if update != Some("1") {
        return Ok(false);
    }
    if ci.is_some_and(|ci| !ci.is_empty() && ci != "false") {
        return Err(format!(
            "{UPDATE_SCHEMA_DESCRIPTION}=1 rewrites the file this test checks, so it is refused \
             where CI is set: regenerate it on your machine and commit it"
        ));
    }
    Ok(true)
}

/// The command that rewrites the file at `path`, naming the crate that holds
/// it by its directory.
fn update_command(path: &Path) -> String {
    let package = path
        .ancestors()
        .skip(1)
        .find(|dir| dir.join("Cargo.toml").is_file())
        .and_then(Path::file_name)
        .map_or_else(|| "<crate>".into(), |name| name.to_string_lossy());
    format!(
        "{UPDATE_SCHEMA_DESCRIPTION}=1 {}=postgres://localhost/postgres cargo test -p {package} \
         --test schema_description -- --ignored",
        crate::FUZ_TEST_POSTGRES_URL
    )
}

/// The lines only one of the two has, in order: `- ` before one of
/// `committed`'s, `+ ` before one of `live`'s. `None` when they are the same
/// text.
fn description_drift(committed: &str, live: &str) -> Option<String> {
    if committed == live {
        return None;
    }
    // `split`, not `lines`, which hides a missing last newline
    let old: Vec<&str> = committed.split('\n').collect();
    let new: Vec<&str> = live.split('\n').collect();
    // `common[i][j]`: the longest common subsequence of `old[i..]` and `new[j..]`
    let mut common = vec![vec![0_usize; new.len() + 1]; old.len() + 1];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            common[i][j] = if old[i] == new[j] {
                common[i + 1][j + 1] + 1
            } else {
                common[i + 1][j].max(common[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut drift = Vec::new();
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            i += 1;
            j += 1;
        } else if j == new.len() || (i < old.len() && common[i + 1][j] >= common[i][j + 1]) {
            drift.push(format!("- {}", old[i]));
            i += 1;
        } else {
            drift.push(format!("+ {}", new[j]));
            j += 1;
        }
    }
    Some(drift.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use fuz_db::{Migration, MigrationNamespace};

    use super::*;
    use crate::{TestDb, TestEngine, TestingDbOptions};

    // The database tests pass `update` as `false`, so a run that regenerates
    // `odd.txt` rewrites no file but that one.

    const BARE_DB: TestingDbOptions<'static> = TestingDbOptions {
        suite: "schema_description",
        migrations: &[],
        setup_sql: None,
        engine: TestEngine::Postgres,
    };

    const ODD_DB: TestingDbOptions<'static> = TestingDbOptions {
        setup_sql: Some(include_str!("../tests/schema_description/odd.sql")),
        ..BARE_DB
    };

    const MIGRATED_DB: TestingDbOptions<'static> = TestingDbOptions {
        migrations: &[MigrationNamespace::new(
            "probe_chain",
            &[
                Migration {
                    name: "probe_schema",
                    sql: "CREATE TABLE probe (id int)",
                },
                Migration {
                    name: "probe_label",
                    sql: "ALTER TABLE probe ADD COLUMN label text",
                },
            ],
        )],
        ..BARE_DB
    };

    /// What a database with nothing in it describes as.
    const BARE_DESCRIPTION: &str =
        "schema public\nextension plpgsql version=1.0 schema=pg_catalog\n";

    fn odd_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/schema_description/odd.txt")
    }

    fn description_file(text: &str) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().expect("tempfile");
        std::fs::write(file.path(), text).expect("write the description");
        file
    }

    /// The lines `assert_description_file` reports for `db` against the file at
    /// `path`.
    async fn reported_drift(db: TestDb, path: PathBuf) -> Vec<String> {
        let failure = tokio::spawn(async move { assert_description_file(&db, &path, false).await })
            .await
            .expect_err("the comparison fails")
            .into_panic();
        failure
            .downcast_ref::<String>()
            .expect("a formatted panic message")
            .lines()
            .filter(|line| line.starts_with("- ") || line.starts_with("+ "))
            .map(ToOwned::to_owned)
            .collect()
    }

    #[test]
    fn another_major_is_refused_naming_it() {
        assert_eq!(check_postgres_major(180_000), Ok(()));
        assert_eq!(check_postgres_major(180_007), Ok(()));
        assert_eq!(
            check_postgres_major(170_010),
            Err(
                "schema descriptions are written by PostgreSQL 18, and this server is \
                 PostgreSQL 17: point FUZ_TEST_POSTGRES_URL at a PostgreSQL 18 server"
                    .to_owned()
            )
        );
        assert!(check_postgres_major(190_001).is_err());
    }

    #[test]
    fn an_update_is_asked_for_by_1_and_refused_under_ci() {
        assert_eq!(update_requested(None, None), Ok(false));
        assert_eq!(update_requested(Some("0"), None), Ok(false));
        assert_eq!(update_requested(None, Some("true")), Ok(false));
        assert_eq!(update_requested(Some("1"), None), Ok(true));
        assert_eq!(update_requested(Some("1"), Some("")), Ok(true));
        assert_eq!(update_requested(Some("1"), Some("false")), Ok(true));
        for ci in ["true", "1"] {
            assert_eq!(
                update_requested(Some("1"), Some(ci)),
                Err(
                    "UPDATE_SCHEMA_DESCRIPTION=1 rewrites the file this test checks, so it is \
                     refused where CI is set: regenerate it on your machine and commit it"
                        .to_owned()
                )
            );
        }
    }

    #[test]
    fn the_command_names_the_crate_that_holds_the_file() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let command = "UPDATE_SCHEMA_DESCRIPTION=1 \
                       FUZ_TEST_POSTGRES_URL=postgres://localhost/postgres \
                       cargo test -p fuz_testing --test schema_description -- --ignored";
        for file in ["schema_description.txt", "tests/schema_description/odd.txt"] {
            assert_eq!(update_command(&manifest_dir.join(file)), command);
        }
    }

    #[test]
    fn drift_is_the_lines_only_one_side_has() {
        let drift = |committed, live| description_drift(committed, live);
        assert_eq!(drift("a\nb\n", "a\nb\n"), None);
        assert_eq!(drift("a\nb\nc\n", "a\nc\n").as_deref(), Some("- b"));
        assert_eq!(drift("a\nc\n", "a\nb\nc\n").as_deref(), Some("+ b"));
        assert_eq!(
            drift("a\nb\nc\n", "a\nx\nc\nd\n").as_deref(),
            Some("- b\n+ x\n+ d")
        );
        // an order or a last newline that differs is a difference
        assert_eq!(drift("a\nb\n", "b\na\n").as_deref(), Some("- a\n+ a"));
        assert!(drift("a", "a\n").is_some());
    }

    #[tokio::test]
    #[ignore = "postgres-only: describes the schema from PostgreSQL's catalogs"]
    async fn an_update_rewrites_the_file() {
        let db = BARE_DB.open().await;
        let file = description_file("stale\n");
        assert_description_file(&db, file.path(), true).await;
        assert_eq!(
            std::fs::read_to_string(file.path()).expect("read it back"),
            BARE_DESCRIPTION
        );
    }

    #[tokio::test]
    #[ignore = "postgres-only: describes the schema from PostgreSQL's catalogs"]
    async fn a_database_with_no_tracker_is_described() {
        let db = BARE_DB.open().await;
        let file = description_file(BARE_DESCRIPTION);
        assert_description_file(&db, file.path(), false).await;
    }

    #[tokio::test]
    #[ignore = "postgres-only: describes the schema from PostgreSQL's catalogs"]
    async fn the_trackers_rows_are_described_in_order() {
        let db = MIGRATED_DB.open().await;
        let file = description_file(BARE_DESCRIPTION);
        let drift = reported_drift(db, file.path().to_owned()).await;
        let migrations: Vec<&String> = drift
            .iter()
            .filter(|line| line.starts_with("+ migration "))
            .collect();
        assert_eq!(
            migrations,
            [
                "+ migration probe_chain 0 probe_schema",
                "+ migration probe_chain 1 probe_label",
            ]
        );
    }

    #[tokio::test]
    #[ignore = "postgres-only: describes the schema from PostgreSQL's catalogs"]
    async fn a_planted_difference_is_reported_alone() {
        let committed = std::fs::read_to_string(odd_path()).expect("read odd.txt");
        let check = "constraint p.c type=c validated=t deferrable=f deferred=f CHECK ((id > 0))";
        let column = "column p.t type=text not_null=f default= collation=C identity= generated=";
        let changed_check = check.replace("> 0", "> 1");
        let changed_column = column.replace("collation=C", "collation=default");
        let planted = committed
            .replace(check, &changed_check)
            .replace(column, &changed_column);
        let file = description_file(&planted);

        let db = ODD_DB.open().await;
        db.get()
            .await
            .expect("pool.get")
            .batch_execute("DROP INDEX p_expr")
            .await
            .expect("drop the index");

        let index = "index p.p_expr valid=t ready=t CREATE INDEX p_expr ON public.p USING btree (lower(t) DESC)";
        assert_eq!(
            reported_drift(db, file.path().to_owned()).await,
            [
                format!("- {changed_column}"),
                format!("+ {column}"),
                format!("- {changed_check}"),
                format!("+ {check}"),
                format!("- {index}"),
            ]
        );
    }
}
