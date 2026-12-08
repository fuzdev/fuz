//! The drift guards over a server's committed `expected_schema.json` — the
//! column map its `/ready` deploy gate embeds — and over the fragments a
//! server merges into it for the namespaces it runs only when mounted.

#![expect(
    clippy::expect_used,
    reason = "a test assertion helper, so a failure panics, and the in-tests carve-out doesn't reach a library module"
)]

use std::path::Path;

use fuz_db::{
    ExpectedSchema, Pool, check_schema_drift, format_schema_drift, merge_expected_schemas,
    query_ready_columns,
};

/// The env var that makes the schema guards rewrite their file.
///
/// [`assert_expected_schema_fixture`] and [`assert_expected_schema_fragment`]
/// rewrite it from the live schema before asserting — set it to `1` after an
/// intentional schema change, then review the diff.
pub const UPDATE_SCHEMA_READY: &str = "UPDATE_SCHEMA_READY";

/// Assert the fixture at `path` equals the `public` column map of `pool`, a
/// fresh bootstrap of the server's migration chain
/// ([`crate::fresh_test_db`]).
///
/// `/ready` checks only that the live database has every column the fixture
/// names, so a stale fixture fails one of two ways: naming a column a
/// migration removed, every deploy answers `503`; missing one a migration
/// added, the addition goes ungated. With [`UPDATE_SCHEMA_READY`] set to `1`
/// it rewrites the fixture first. Also asserts the map keeps the
/// `schema_version` tracker (so a never-migrated database fails readiness)
/// and that the drift check flags a missing column.
///
/// # Panics
///
/// On a database failure, an unreadable or unparseable fixture, or drift.
pub async fn assert_expected_schema_fixture(pool: &Pool, path: &Path) {
    let live = ready_columns(pool).await;
    assert!(
        live.contains_key("schema_version"),
        "query_ready_columns keeps the schema_version tracker"
    );

    if std::env::var(UPDATE_SCHEMA_READY).as_deref() == Ok("1") {
        write_schema(path, &live);
    }

    let committed = read_schema(path);
    assert_eq!(
        live, committed,
        "expected_schema.json drifted from a fresh bootstrap — regenerate with {UPDATE_SCHEMA_READY}=1"
    );

    assert!(check_schema_drift(&live, &committed).ok);
    let mut absent = committed;
    absent
        .entry("schema_version".to_owned())
        .or_default()
        .push("nonexistent_col".to_owned());
    assert!(
        !check_schema_drift(&live, &absent).ok,
        "the drift check flags a missing column"
    );
}

/// Assert the fragment at `path` names exactly what one namespace adds to a
/// chain.
///
/// That is the columns of `with_namespace`, a fresh bootstrap of the chain
/// plus the namespace, that `base`, a fresh bootstrap of the chain alone,
/// lacks.
///
/// For a server that runs a namespace only when it mounts what the namespace
/// serves, and merges the namespace's fragment into its base fixture
/// ([`fuz_db::merge_expected_schemas`]) when it does; the base is guarded by
/// [`assert_expected_schema_fixture`]. A fragment may add columns to a table
/// of the chain. With [`UPDATE_SCHEMA_READY`] set to `1` it rewrites the
/// fragment first. Also asserts the namespace only adds (every column of
/// `base` survives it) and that the base merged with the fragment is
/// `with_namespace`'s map.
///
/// # Panics
///
/// On a database failure, an unreadable or unparseable fragment, a namespace
/// that drops a column of the chain, or drift.
pub async fn assert_expected_schema_fragment(base: &Pool, with_namespace: &Pool, path: &Path) {
    let base = ready_columns(base).await;
    let live = ready_columns(with_namespace).await;
    let fragment = schema_additions(&base, &live);

    if std::env::var(UPDATE_SCHEMA_READY).as_deref() == Ok("1") {
        write_schema(path, &fragment);
    }

    let committed = read_schema(path);
    assert_eq!(
        fragment,
        committed,
        "{} drifted from what its namespace adds to a fresh bootstrap — regenerate with {UPDATE_SCHEMA_READY}=1",
        path.display()
    );
    assert_eq!(
        merge_expected_schemas([base, committed]),
        live,
        "the base merged with the fragment is the namespace's fresh bootstrap"
    );
}

/// The `public` column map of `pool`, keeping the `schema_version` tracker.
async fn ready_columns(pool: &Pool) -> ExpectedSchema {
    let client = pool.get().await.expect("pool.get");
    query_ready_columns(&client, "public")
        .await
        .expect("query ready columns")
}

/// The columns of `live` that `base` lacks, by table.
///
/// # Panics
///
/// When `live` lacks a column of `base`: a namespace only adds.
fn schema_additions(base: &ExpectedSchema, live: &ExpectedSchema) -> ExpectedSchema {
    let dropped = check_schema_drift(live, base);
    assert!(
        dropped.ok,
        "the namespace drops what the chain made, so it can't be a fragment:\n{}",
        format_schema_drift(&dropped)
    );
    live.iter()
        .filter_map(|(table, columns)| {
            let base_columns = base.get(table).map_or(&[][..], Vec::as_slice);
            let added: Vec<String> = columns
                .iter()
                .filter(|column| !base_columns.contains(column))
                .cloned()
                .collect();
            (!added.is_empty()).then(|| (table.clone(), added))
        })
        .collect()
}

fn write_schema(path: &Path, schema: &ExpectedSchema) {
    let json = serde_json::to_string_pretty(schema).expect("serialize fixture") + "\n";
    std::fs::write(path, json).expect("write fixture");
}

fn read_schema(path: &Path) -> ExpectedSchema {
    let raw = std::fs::read_to_string(path).expect("read the committed fixture");
    serde_json::from_str(&raw).expect("parse the committed fixture")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TestEngine, TestingDbOptions};
    use fuz_db::{Migration, MigrationNamespace};

    fn map(entries: &[(&str, &[&str])]) -> ExpectedSchema {
        entries
            .iter()
            .map(|(table, columns)| {
                (
                    (*table).to_owned(),
                    columns.iter().map(|c| (*c).to_owned()).collect(),
                )
            })
            .collect()
    }

    const CHAIN: MigrationNamespace = MigrationNamespace::new(
        "fragment_chain",
        &[Migration {
            name: "probe",
            sql: "CREATE TABLE probe (id int PRIMARY KEY, label text)",
        }],
    );

    const KIND: MigrationNamespace = MigrationNamespace::new(
        "fragment_kind",
        &[Migration {
            name: "probe_kind",
            sql: "CREATE TABLE probe_kind (id int PRIMARY KEY, body text); \
                  ALTER TABLE probe ADD COLUMN note text",
        }],
    );

    const DROPPING: MigrationNamespace = MigrationNamespace::new(
        "fragment_dropping",
        &[Migration {
            name: "probe_dropping",
            sql: "ALTER TABLE probe ADD COLUMN note text; ALTER TABLE probe DROP COLUMN label",
        }],
    );

    const fn db(migrations: &'static [MigrationNamespace]) -> TestingDbOptions<'static> {
        TestingDbOptions {
            suite: "fuz_testing",
            migrations,
            setup_sql: None,
            engine: TestEngine::Any,
        }
    }

    /// What `KIND` adds to `CHAIN`: its table, and its column on the chain's.
    fn kind_fragment() -> ExpectedSchema {
        map(&[("probe", &["note"]), ("probe_kind", &["body", "id"])])
    }

    fn fragment_file(schema: &ExpectedSchema) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().expect("tempfile");
        write_schema(file.path(), schema);
        file
    }

    #[test]
    fn additions_are_new_tables_and_new_columns() {
        let base = map(&[("probe", &["id"]), ("schema_version", &["name"])]);
        let live = map(&[
            ("probe", &["id", "note"]),
            ("probe_kind", &["body", "id"]),
            ("schema_version", &["name"]),
        ]);
        assert_eq!(schema_additions(&base, &live), kind_fragment());
        assert!(schema_additions(&base, &base).is_empty());
    }

    #[test]
    #[should_panic(expected = "the namespace drops what the chain made")]
    fn additions_refuse_a_dropped_column() {
        let base = map(&[("probe", &["id", "note"])]);
        let live = map(&[("probe", &["note"])]);
        let _ = schema_additions(&base, &live);
    }

    #[tokio::test]
    async fn a_committed_fragment_matches_what_its_namespace_adds() {
        let base = db(&[CHAIN]).open().await;
        let with_kind = db(&[CHAIN, KIND]).open().await;
        let file = fragment_file(&kind_fragment());
        assert_expected_schema_fragment(&base, &with_kind, file.path()).await;
    }

    #[tokio::test]
    #[should_panic(expected = "drifted from what its namespace adds")]
    async fn a_stale_fragment_fails() {
        let base = db(&[CHAIN]).open().await;
        let with_kind = db(&[CHAIN, KIND]).open().await;
        let file = fragment_file(&map(&[("probe_kind", &["body", "id"])]));
        assert_expected_schema_fragment(&base, &with_kind, file.path()).await;
    }

    #[tokio::test]
    #[should_panic(expected = "the namespace drops what the chain made")]
    async fn a_namespace_that_drops_a_column_fails() {
        let base = db(&[CHAIN]).open().await;
        let dropping = db(&[CHAIN, DROPPING]).open().await;
        let file = fragment_file(&map(&[("probe", &["note"])]));
        assert_expected_schema_fragment(&base, &dropping, file.path()).await;
    }
}
