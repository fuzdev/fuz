//! Integration tests for `fuz_db` against a live database, a fresh one per
//! test (`fuz_testing::fresh_test_db`): pglet by default, PostgreSQL under
//! `FUZ_TEST_POSTGRES_URL`. The tests that observe what only PostgreSQL has
//! (backend cancellation, lock waits) run on it alone.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]
#![expect(
    clippy::items_after_statements,
    reason = "tests declare their fixture items beside the statements that use them"
)]

use std::collections::BTreeMap;

use fuz_db::{
    ChecksumMismatch, DbError, Divergence, Migration, MigrationError, MigrationNamespace, Pool,
    RESERVED_NAMESPACES, assert_migration_namespaces, assert_valid_sql_identifier, baseline,
    check_schema_drift, commit_checked, format_db_status, is_pg_foreign_key_violation,
    is_pg_unique_violation, migration_checksum, query_db_status, query_opt_prepared,
    query_ready_columns, query_schema_snapshot, run_migrations, sqlstate_in_chain,
};
use fuz_testing::{LogCapture, TestEngine, TestingDbOptions, execute_sql, query_scalar};

/// A bare database: no migration chain, no tracker.
const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_db",
    migrations: &[],
    setup_sql: None,
    engine: TestEngine::Any,
};

#[tokio::test]
async fn pool_acquire_works() {
    let pool = DB.open().await;
    let client = pool.get().await.expect("pool get");
    let row = client.query_one("SELECT 42::int4 as v", &[]).await.unwrap();
    let v: i32 = row.get("v");
    assert_eq!(v, 42);
}

/// The statement `query_opt_prepared` runs is prepared once on the connection:
/// a second call, and a call in a transaction on it, reuse the cached
/// statement (one cache entry, and the answer each time).
#[tokio::test]
async fn query_opt_prepared_prepares_once_per_connection() {
    const SQL: &str = "SELECT $1::int4 + 1 AS v";
    let pool = DB.open().await;
    let mut client = pool.get().await.unwrap();
    assert_eq!(client.statement_cache.size(), 0);

    for n in [1_i32, 2] {
        let row = query_opt_prepared(&client, SQL, &[&n])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get::<_, i32>("v"), n + 1);
    }
    assert_eq!(client.statement_cache.size(), 1);

    let tx = client.transaction().await.unwrap();
    let row = query_opt_prepared(&tx, SQL, &[&9_i32])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<_, i32>("v"), 10);
    tx.commit().await.unwrap();
    assert_eq!(client.statement_cache.size(), 1);

    let none = query_opt_prepared(&client, "SELECT 1 WHERE false", &[])
        .await
        .unwrap();
    assert!(none.is_none());
    assert_eq!(client.statement_cache.size(), 2);
}

#[tokio::test]
async fn commit_checked_commits_a_healthy_transaction() {
    let pool = DB.open().await;

    execute_sql(
        &pool,
        "CREATE TABLE tx_commit_test (id INTEGER PRIMARY KEY)",
        &[],
    )
    .await;

    let mut client = pool.get().await.unwrap();
    let tx = client.transaction().await.unwrap();
    tx.execute("INSERT INTO tx_commit_test (id) VALUES ($1)", &[&1_i32])
        .await
        .unwrap();
    tx.execute("INSERT INTO tx_commit_test (id) VALUES ($1)", &[&2_i32])
        .await
        .unwrap();
    commit_checked(tx).await.unwrap();
    drop(client);

    let count: i64 = query_scalar(&pool, "SELECT COUNT(*) FROM tx_commit_test", &[]).await;
    assert_eq!(count, 2);
}

#[tokio::test]
async fn transaction_rolls_back_when_an_error_drops_it() {
    let pool = DB.open().await;

    execute_sql(
        &pool,
        "CREATE TABLE tx_rollback_test (id INTEGER PRIMARY KEY)",
        &[],
    )
    .await;

    // The production shape: `?` returns early on the failed statement, and the
    // dropped transaction rolls back — no commit is attempted.
    async fn insert_duplicate(pool: &Pool) -> Result<(), DbError> {
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        tx.execute("INSERT INTO tx_rollback_test (id) VALUES ($1)", &[&1_i32])
            .await?;
        // a duplicate-key error mid-transaction
        tx.execute("INSERT INTO tx_rollback_test (id) VALUES ($1)", &[&1_i32])
            .await?;
        commit_checked(tx).await
    }
    let result = insert_duplicate(&pool).await;

    let Err(DbError::Postgres(source)) = &result else {
        panic!("expected the duplicate-key error, got {result:?}");
    };
    assert!(is_pg_unique_violation(source));

    let count: i64 = query_scalar(&pool, "SELECT COUNT(*) FROM tx_rollback_test", &[]).await;
    assert_eq!(count, 0, "rollback should leave the table empty");
}

#[tokio::test]
async fn a_healthy_transaction_dropped_before_commit_rolls_back() {
    // An early return on a non-database error leaves the transaction healthy,
    // so only the drop's rollback keeps the insert from persisting.
    let pool = DB.open().await;

    execute_sql(
        &pool,
        "CREATE TABLE tx_drop_test (id INTEGER PRIMARY KEY)",
        &[],
    )
    .await;

    async fn insert_then_bail(pool: &Pool) -> Result<(), DbError> {
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        tx.execute("INSERT INTO tx_drop_test (id) VALUES ($1)", &[&1_i32])
            .await?;
        Err(DbError::InvalidIdentifier("test bail".to_owned()))?;
        commit_checked(tx).await
    }
    let result = insert_then_bail(&pool).await;
    assert!(
        matches!(result, Err(DbError::InvalidIdentifier(_))),
        "expected the bail, got {result:?}"
    );

    let count: i64 = query_scalar(&pool, "SELECT COUNT(*) FROM tx_drop_test", &[]).await;
    assert_eq!(count, 0, "the dropped transaction should roll back");
}

#[tokio::test]
async fn commit_checked_refuses_a_transaction_a_swallowed_error_aborted() {
    // Code that drops a failed statement's error and carries on leaves the
    // transaction aborted. `COMMIT` would roll it back without an error;
    // the checked commit reports it instead, and nothing persists.
    let pool = DB.open().await;

    execute_sql(
        &pool,
        "CREATE TABLE tx_aborted_test (id INTEGER PRIMARY KEY)",
        &[],
    )
    .await;

    let mut client = pool.get().await.unwrap();
    let tx = client.transaction().await.unwrap();
    tx.execute("INSERT INTO tx_aborted_test (id) VALUES ($1)", &[&1_i32])
        .await
        .unwrap();
    let duplicate = tx
        .execute("INSERT INTO tx_aborted_test (id) VALUES ($1)", &[&1_i32])
        .await;
    assert!(duplicate.is_err(), "the swallowed statement must fail");
    let result = commit_checked(tx).await;
    drop(client);

    let Err(DbError::TransactionAborted(source)) = result else {
        panic!("expected TransactionAborted, got {result:?}");
    };
    assert_eq!(
        source.code(),
        Some(&tokio_postgres::error::SqlState::IN_FAILED_SQL_TRANSACTION)
    );

    let count: i64 = query_scalar(&pool, "SELECT COUNT(*) FROM tx_aborted_test", &[]).await;
    assert_eq!(count, 0, "the aborted transaction left nothing behind");
}

#[tokio::test]
#[ignore = "pglet: DEFERRABLE constraints"]
async fn commit_checked_reports_a_commit_time_constraint_failure() {
    // A deferred constraint passes the probe (the transaction is healthy) and
    // fails at `COMMIT` itself, which PostgreSQL reports as an error — the
    // checked commit surfaces it as `DbError::CommitFailed`, never `Ok`.
    let pool = DB.postgres_only().open().await;

    execute_sql(
        &pool,
        "CREATE TABLE tx_deferred_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE tx_deferred_child (parent_id INTEGER
             REFERENCES tx_deferred_parent (id) DEFERRABLE INITIALLY DEFERRED)",
        &[],
    )
    .await;

    let mut client = pool.get().await.unwrap();
    let tx = client.transaction().await.unwrap();
    tx.execute(
        "INSERT INTO tx_deferred_child (parent_id) VALUES ($1)",
        &[&1_i32],
    )
    .await
    .unwrap();
    let result = commit_checked(tx).await;
    drop(client);

    let Err(DbError::CommitFailed(source)) = result else {
        panic!("expected a COMMIT-time failure, got {result:?}");
    };
    assert!(is_pg_foreign_key_violation(&source), "{source:?}");

    let count: i64 = query_scalar(&pool, "SELECT COUNT(*) FROM tx_deferred_child", &[]).await;
    assert_eq!(count, 0, "the failed commit left nothing behind");
}

#[tokio::test]
async fn migration_runner_applies_two_namespaces() {
    const MIGRATIONS_A: &[Migration] = &[
        Migration {
            name: "create_alpha",
            sql: "CREATE TABLE m_apply_alpha (id SERIAL PRIMARY KEY, name TEXT NOT NULL)",
        },
        Migration {
            name: "add_alpha_index",
            sql: "CREATE INDEX idx_m_apply_alpha_name ON m_apply_alpha (name)",
        },
    ];
    const MIGRATIONS_B: &[Migration] = &[Migration {
        name: "create_beta",
        sql: "CREATE TABLE m_apply_beta (id UUID PRIMARY KEY DEFAULT gen_random_uuid())",
    }];

    let pool = DB.open().await;

    let namespaces = [
        MigrationNamespace::new("fuz_db_test_apply_alpha", MIGRATIONS_A),
        MigrationNamespace::new("fuz_db_test_apply_beta", MIGRATIONS_B),
    ];

    let results = run_migrations(&pool, &namespaces).await.unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].namespace, "fuz_db_test_apply_alpha");
    assert_eq!(
        results[0].applied_names,
        vec!["create_alpha", "add_alpha_index"]
    );
    assert_eq!(results[1].namespace, "fuz_db_test_apply_beta");
    assert_eq!(results[1].applied_names, vec!["create_beta"]);

    // Re-running is idempotent: both namespaces are up-to-date so the
    // result list is empty.
    let results = run_migrations(&pool, &namespaces).await.unwrap();
    assert!(
        results.is_empty(),
        "expected idempotent re-run, got {results:?}"
    );

    // Verify schema_version rows.
    let client = pool.get().await.unwrap();
    let rows = client
        .query(
            "SELECT name, sequence FROM schema_version WHERE namespace = $1 ORDER BY sequence",
            &[&"fuz_db_test_apply_alpha"],
        )
        .await
        .unwrap();
    let names: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    let seqs: Vec<i32> = rows.iter().map(|r| r.get::<_, i32>(1)).collect();
    assert_eq!(names, vec!["create_alpha", "add_alpha_index"]);
    assert_eq!(seqs, vec![0, 1]);

    drop(client);
}

#[tokio::test]
async fn query_ready_columns_reports_columns_and_drift() {
    // Base migration creates the table; an APPENDED migration adds the column
    // (the append-migration discipline `fuz_auth::migrations` documents). The
    // readiness probe should then see the full column set on a fresh bootstrap.
    const MIGRATIONS: &[Migration] = &[
        Migration {
            name: "create_ready_probe",
            sql: "CREATE TABLE m_ready_probe (id SERIAL PRIMARY KEY, name TEXT NOT NULL)",
        },
        Migration {
            name: "add_ready_probe_deleted_at",
            sql: "ALTER TABLE m_ready_probe ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ",
        },
    ];

    let pool = DB.open().await;

    run_migrations(
        &pool,
        &[MigrationNamespace::new("fuz_db_test_ready", MIGRATIONS)],
    )
    .await
    .unwrap();

    let client = pool.get().await.unwrap();
    let live = query_ready_columns(&client, "public").await.unwrap();

    // The probe sees the appended column on a fresh bootstrap...
    assert_eq!(
        live.get("m_ready_probe"),
        Some(&vec![
            "deleted_at".to_owned(),
            "id".to_owned(),
            "name".to_owned(),
        ]),
    );
    // ...and keeps schema_version (unlike query_schema_snapshot) so a
    // never-migrated DB fails readiness.
    assert!(
        live.contains_key("schema_version"),
        "query_ready_columns keeps the schema_version tracker"
    );

    let expect = |cols: &[&str]| -> BTreeMap<String, Vec<String>> {
        let mut m = BTreeMap::new();
        m.insert(
            "m_ready_probe".to_owned(),
            cols.iter().map(|c| (*c).to_owned()).collect(),
        );
        m
    };

    // Live covers the expected subset → ready.
    assert!(check_schema_drift(&live, &expect(&["id", "name", "deleted_at"])).ok);

    // A column the deployed code expects but the DB lacks → drift (the outage
    // class: an in-place base-DDL edit that never reached this DB).
    let drift = check_schema_drift(&live, &expect(&["id", "name", "deleted_at", "absent_col"]));
    assert!(!drift.ok);
    assert_eq!(drift.missing_columns.len(), 1);
    assert_eq!(drift.missing_columns[0].columns, vec!["absent_col"]);

    // An expected table the DB lacks → drift.
    let mut absent_table = BTreeMap::new();
    absent_table.insert("m_ready_absent".to_owned(), vec!["id".to_owned()]);
    let drift = check_schema_drift(&live, &absent_table);
    assert!(!drift.ok);
    assert_eq!(drift.missing_tables, vec!["m_ready_absent"]);

    drop(client);
}

#[tokio::test]
async fn migration_runner_detects_name_divergence() {
    const CANONICAL: &[Migration] = &[Migration {
        name: "create_diverge",
        sql: "CREATE TABLE m_diverge (id SERIAL PRIMARY KEY, name TEXT NOT NULL)",
    }];
    const DIVERGED: &[Migration] = &[Migration {
        name: "renamed_diverge",
        sql: "CREATE TABLE m_diverge (id SERIAL)",
    }];

    let pool = DB.open().await;

    // Apply the canonical chain.
    run_migrations(
        &pool,
        &[MigrationNamespace::new("fuz_db_test_diverge", CANONICAL)],
    )
    .await
    .unwrap();

    // Now run with a divergent first-name and expect the runner to
    // refuse with name-divergence-at-N.
    let err = run_migrations(
        &pool,
        &[MigrationNamespace::new("fuz_db_test_diverge", DIVERGED)],
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("name-divergence-at-N"),
        "expected name-divergence error, got: {msg}"
    );
    match err {
        DbError::Migration(MigrationError::Diverged {
            namespace,
            divergence: Divergence::NameMismatch { position: 0, .. },
        }) => assert_eq!(namespace, "fuz_db_test_diverge"),
        other => panic!("expected a name-mismatch divergence, got {other:?}"),
    }
}

#[tokio::test]
async fn migration_runner_detects_binary_older_than_db() {
    const FULL: &[Migration] = &[
        Migration {
            name: "older_step_one",
            sql: "CREATE TABLE m_older (id SERIAL PRIMARY KEY)",
        },
        Migration {
            name: "older_step_two",
            sql: "ALTER TABLE m_older ADD COLUMN name TEXT",
        },
    ];
    const SHORTER: &[Migration] = &[Migration {
        name: "older_step_one",
        sql: "CREATE TABLE m_older (id SERIAL PRIMARY KEY)",
    }];

    let pool = DB.open().await;

    // Apply the full chain.
    run_migrations(&pool, &[MigrationNamespace::new("fuz_db_test_older", FULL)])
        .await
        .unwrap();

    // Now run with a shorter code-side chain and expect the runner to
    // refuse with binary-older-than-db.
    let err = run_migrations(
        &pool,
        &[MigrationNamespace::new("fuz_db_test_older", SHORTER)],
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("binary-older-than-db"),
        "expected binary-older-than-db error, got: {msg}"
    );
    match err {
        DbError::Migration(MigrationError::Diverged {
            divergence: Divergence::BinaryOlder { declared, unknown },
            ..
        }) => {
            assert_eq!(declared, 1);
            assert_eq!(unknown, ["older_step_two"]);
        }
        other => panic!("expected a binary-older divergence, got {other:?}"),
    }
}

#[tokio::test]
async fn baseline_records_names_without_executing() {
    let pool = DB.open().await;

    const MIGRATIONS_C: &[Migration] = &[
        Migration {
            name: "step_one",
            sql: "CREATE TABLE gamma_test (id SERIAL)",
        },
        Migration {
            name: "step_two",
            sql: "ALTER TABLE gamma_test ADD COLUMN name TEXT",
        },
    ];
    let ns = MigrationNamespace::new("fuz_db_test_gamma", MIGRATIONS_C);

    // Baseline as if step_one had already been applied out of band.
    baseline(&pool, &ns, &["step_one"]).await.unwrap();

    // schema_version reflects the baseline.
    let client = pool.get().await.unwrap();
    let rows = client
        .query(
            "SELECT name FROM schema_version WHERE namespace = $1",
            &[&"fuz_db_test_gamma"],
        )
        .await
        .unwrap();
    let names: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    assert_eq!(names, vec!["step_one"]);

    // gamma_test was NOT created by baseline — the body wasn't executed.
    let table_exists: bool = client
        .query_one(
            "SELECT EXISTS (
                SELECT 1 FROM information_schema.tables
                WHERE table_schema = 'public' AND table_name = 'gamma_test'
            )",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!table_exists, "baseline must not execute migration bodies");

    drop(client);
}

#[tokio::test]
#[ignore = "postgres-only: stalls concurrent boots with pg_sleep"]
async fn advisory_lock_two_concurrent_boots_both_succeed() {
    // Two runners on one namespace at once, the chain held open by a sleep
    // after its DDL so the two overlap. The advisory lock serializes them:
    // the second waits for the first's commit, reads the migration applied,
    // and succeeds with nothing to do. Without the lock both chains run the
    // `CREATE TABLE` and the loser fails on the catalog's unique index.
    let pool = DB.postgres_only().open().await;

    const MIGRATIONS_D: &[Migration] = &[Migration {
        name: "create_delta",
        sql: "CREATE TABLE delta_test (id SERIAL PRIMARY KEY); SELECT pg_sleep(0.3)",
    }];
    let boot = |pool: Pool| {
        tokio::spawn(async move {
            run_migrations(
                &pool,
                &[MigrationNamespace::new("fuz_db_test_delta", MIGRATIONS_D)],
            )
            .await
        })
    };
    let h1 = boot(pool.clone());
    let h2 = boot(pool.clone());
    let r1 = h1.await.unwrap().expect("first concurrent boot");
    let r2 = h2.await.unwrap().expect("second concurrent boot");

    let applied: Vec<&String> = r1
        .iter()
        .chain(&r2)
        .flat_map(|r| &r.applied_names)
        .collect();
    assert_eq!(
        applied,
        ["create_delta"],
        "one boot applies, the other finds it applied"
    );
}

#[tokio::test]
#[ignore = "postgres-only: reads pg_locks"]
async fn migration_waits_on_the_ts_twins_namespace_lock() {
    // The TS twin takes `pg_advisory_xact_lock` on the same `bigint` key
    // inside its chain transaction. Held here in that form, it keeps this
    // runner waiting until the holder commits — the key's value and the
    // lock's `bigint` binding pinned against a real server. The key is
    // djb2 of the namespace, sign-extended (`namespace_lock_key`).
    const NAMESPACE: &str = "fuz_db_test_lock_wait";
    const KEY: i64 = -1_425_090_598;
    let pool = DB.postgres_only().open().await;

    let mut holder = pool.get().await.expect("holder: pool get");
    let tx = holder.transaction().await.expect("holder: begin");
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&KEY])
        .await
        .expect("holder: lock");

    const MIGRATIONS: &[Migration] = &[Migration {
        name: "create_lock_wait",
        sql: "CREATE TABLE lock_wait_test (id INT)",
    }];
    let runner_pool = pool.clone();
    let runner = tokio::spawn(async move {
        run_migrations(
            &runner_pool,
            &[MigrationNamespace::new(NAMESPACE, MIGRATIONS)],
        )
        .await
    });

    // the runner is seen waiting on an advisory lock, not finished
    let observer = pool.get().await.expect("observer: pool get");
    let mut waiting = false;
    for _ in 0..200 {
        let row = observer
            .query_one(
                "SELECT count(*) FROM pg_locks
                 WHERE locktype = 'advisory' AND NOT granted
                   AND classid = (($1::bigint >> 32) & 4294967295)::oid
                   AND objid = ($1::bigint & 4294967295)::oid
                   AND objsubid = 1",
                &[&KEY],
            )
            .await
            .expect("observer: pg_locks");
        if row.get::<_, i64>(0) > 0 {
            waiting = true;
            break;
        }
        assert!(
            !runner.is_finished(),
            "the runner finished while the lock was held"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        waiting,
        "the runner never waited on the namespace's advisory lock"
    );
    assert!(!runner.is_finished());

    tx.commit().await.expect("holder: commit");
    let results = runner
        .await
        .unwrap()
        .expect("runner after the holder commits");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].applied_names, ["create_lock_wait"]);

    drop(observer);
    drop(holder);
}

#[tokio::test]
#[ignore = "postgres-only: cancels a backend (pg_cancel_backend)"]
async fn a_failed_namespace_lock_names_the_namespace_and_keeps_its_sqlstate() {
    // The runner waits on a lock held here until an observer cancels its
    // wait, failing the lock statement with `57014`. The run fails naming
    // the namespace, with the driver error (and its code) as the source.
    const NAMESPACE: &str = "fuz_db_test_lock_fail";
    // djb2 of the namespace, sign-extended (`namespace_lock_key`).
    const KEY: i64 = -1_425_701_535;
    let pool = DB.postgres_only().open().await;

    let mut holder = pool.get().await.expect("holder: pool get");
    let tx = holder.transaction().await.expect("holder: begin");
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&KEY])
        .await
        .expect("holder: lock");

    const MIGRATIONS: &[Migration] = &[Migration {
        name: "create_lock_fail",
        sql: "CREATE TABLE lock_fail_test (id INT)",
    }];
    let runner_pool = pool.clone();
    let runner = tokio::spawn(async move {
        run_migrations(
            &runner_pool,
            &[MigrationNamespace::new(NAMESPACE, MIGRATIONS)],
        )
        .await
    });

    let observer = pool.get().await.expect("observer: pool get");
    let mut cancelled = false;
    for _ in 0..200 {
        let row = observer
            .query_one(
                "SELECT count(pg_cancel_backend(pid)) FROM pg_locks
                 WHERE locktype = 'advisory' AND NOT granted
                   AND classid = (($1::bigint >> 32) & 4294967295)::oid
                   AND objid = ($1::bigint & 4294967295)::oid
                   AND objsubid = 1",
                &[&KEY],
            )
            .await
            .expect("observer: cancel the waiter");
        if row.get::<_, i64>(0) > 0 {
            cancelled = true;
            break;
        }
        assert!(
            !runner.is_finished(),
            "the runner finished while the lock was held"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(cancelled, "the runner never waited on the namespace's lock");

    let err = runner
        .await
        .unwrap()
        .expect_err("a cancelled lock fails the run");
    let DbError::Migration(migration_err) = err else {
        panic!("expected a migration error, got {err:?}");
    };
    assert_eq!(sqlstate_in_chain(&migration_err), Some("57014"));
    let MigrationError::LockFailed { namespace, source } = &migration_err else {
        panic!("expected LockFailed, got {migration_err:?}");
    };
    assert_eq!(namespace, NAMESPACE);
    assert_eq!(
        source.code(),
        Some(&tokio_postgres::error::SqlState::QUERY_CANCELED)
    );
    assert!(
        migration_err
            .to_string()
            .starts_with("migration-lock-failed: namespace \"fuz_db_test_lock_fail\""),
        "{migration_err}"
    );

    tx.commit().await.expect("holder: commit");
    drop(observer);
    drop(holder);
    // nothing ran: the namespace has no rows and the table was never created
    let client = pool.get().await.expect("check: pool get");
    let rows = client
        .query(
            "SELECT 1 FROM schema_version WHERE namespace = $1",
            &[&NAMESPACE],
        )
        .await
        .expect("check: tracker rows");
    assert!(rows.is_empty());
    drop(client);
}

#[tokio::test]
async fn pg_error_classification_unique_violation() {
    let pool = DB.open().await;

    let client = pool.get().await.unwrap();
    client
        .batch_execute("CREATE TABLE pg_err_uniq (id INT PRIMARY KEY)")
        .await
        .unwrap();
    client
        .execute("INSERT INTO pg_err_uniq (id) VALUES ($1)", &[&1_i32])
        .await
        .unwrap();
    let err = client
        .execute("INSERT INTO pg_err_uniq (id) VALUES ($1)", &[&1_i32])
        .await
        .unwrap_err();

    assert!(is_pg_unique_violation(&err));
    assert!(!is_pg_foreign_key_violation(&err));
    // the code is found behind a wrapper's `source()` too
    assert_eq!(sqlstate_in_chain(&err), Some("23505"));
    assert_eq!(sqlstate_in_chain(&DbError::Postgres(err)), Some("23505"));

    drop(client);
}

#[tokio::test]
async fn pg_error_classification_foreign_key_violation() {
    let pool = DB.open().await;

    let client = pool.get().await.unwrap();
    client
        .batch_execute(
            "CREATE TABLE pg_err_fk_parent (id INT PRIMARY KEY);
             CREATE TABLE pg_err_fk_child (
                id INT PRIMARY KEY,
                parent_id INT NOT NULL REFERENCES pg_err_fk_parent(id)
             )",
        )
        .await
        .unwrap();
    let err = client
        .execute(
            "INSERT INTO pg_err_fk_child (id, parent_id) VALUES ($1, $2)",
            &[&1_i32, &999_i32],
        )
        .await
        .unwrap_err();

    assert!(!is_pg_unique_violation(&err));
    assert!(is_pg_foreign_key_violation(&err), "{err:?}");

    drop(client);
}

#[tokio::test]
async fn pg_error_classification_restrict_violation() {
    let pool = DB.open().await;

    let client = pool.get().await.unwrap();
    client
        .batch_execute(
            "CREATE TABLE pg_err_restrict_parent (id INT PRIMARY KEY);
             CREATE TABLE pg_err_restrict_child (
                id INT PRIMARY KEY,
                parent_id INT NOT NULL
                    REFERENCES pg_err_restrict_parent(id) ON DELETE RESTRICT
             );
             INSERT INTO pg_err_restrict_parent (id) VALUES (1);
             INSERT INTO pg_err_restrict_child (id, parent_id) VALUES (1, 1);",
        )
        .await
        .unwrap();
    let err = client
        .execute(
            "DELETE FROM pg_err_restrict_parent WHERE id = $1",
            &[&1_i32],
        )
        .await
        .unwrap_err();

    // the refusal's code depends on the server version (23001 from PG 18 on,
    // 23503 before), so this pins the predicate and not the code
    assert!(is_pg_foreign_key_violation(&err), "{err:?}");

    drop(client);
}

#[test]
fn sql_identifier_rejects_injection_attempts() {
    // Pure unit-level — duplicates the in-file tests so the integration
    // surface guarantees the export is wired correctly.
    assert!(assert_valid_sql_identifier("account").is_ok());
    assert!(assert_valid_sql_identifier("schema_version").is_ok());
    assert!(assert_valid_sql_identifier("users; DROP TABLE accounts").is_err());
    assert!(assert_valid_sql_identifier("users--").is_err());
    assert!(assert_valid_sql_identifier("1table").is_err());
    assert!(assert_valid_sql_identifier("").is_err());
}

/// A spine namespace in a mode other than its own is refused before the runner
/// touches the database (the pool points at nothing).
#[tokio::test]
async fn a_spine_namespace_in_another_mode_is_refused() {
    let pool = fuz_testing::unreachable_pool();
    for name in RESERVED_NAMESPACES {
        let append_only = MigrationNamespace::spine(name, &[]);
        let (own, changed) = if *name == "fuz_cell" {
            (append_only.editable(), append_only)
        } else {
            (append_only, append_only.editable())
        };
        assert!(assert_migration_namespaces(&[own]).is_ok(), "{name}");
        for err in [
            run_migrations(&pool, &[own, changed]).await.unwrap_err(),
            baseline(&pool, &changed, &[]).await.unwrap_err(),
        ] {
            assert!(
                matches!(
                    &err,
                    DbError::Migration(MigrationError::NamespaceModeChanged { namespace, editable })
                        if namespace == name && *editable == own.editable
                ),
                "{err:?}"
            );
        }
    }
}

/// A consumer namespace bearing a reserved spine name is refused before the
/// runner touches the database, naming the namespace — the pool here points at
/// nothing, so reaching it would fail differently. A spine-built namespace
/// under an unreserved name is refused the same way.
#[tokio::test]
async fn reserved_namespace_rejection() {
    assert_eq!(RESERVED_NAMESPACES, ["fuz_auth", "fuz_cell", "fuz_facts"]);
    let pool = fuz_testing::unreachable_pool();
    for name in RESERVED_NAMESPACES {
        let consumer_list = [
            MigrationNamespace::new("my_app", &[]),
            MigrationNamespace::new(name, &[]),
        ];
        let err = run_migrations(&pool, &consumer_list)
            .await
            .expect_err("a consumer namespace under a reserved name is refused");
        assert!(
            matches!(&err, DbError::Migration(MigrationError::NamespaceReserved { namespace }) if namespace == name)
                && err.to_string().contains(&format!("\"{name}\""))
                && err.to_string().contains("reserved"),
            "refusal names the namespace: {err:?}",
        );
        let err = baseline(&pool, &MigrationNamespace::new(name, &[]), &[])
            .await
            .expect_err("baseline refuses it too");
        assert!(
            matches!(
                &err,
                DbError::Migration(MigrationError::NamespaceReserved { .. })
            ) && err.to_string().contains("reserved"),
            "{err:?}"
        );
    }
    let err = run_migrations(&pool, &[MigrationNamespace::spine("my_app", &[])])
        .await
        .expect_err("a spine-built namespace must use a reserved name");
    assert!(
        matches!(&err, DbError::Migration(MigrationError::NamespaceNotReserved { namespace }) if namespace == "my_app")
            && err.to_string().contains("\"my_app\""),
        "{err:?}"
    );
}

#[tokio::test]
async fn schema_snapshot_is_deterministic_and_shaped() {
    const MIGRATIONS: &[Migration] = &[
        Migration {
            name: "create_snap",
            sql: "CREATE TABLE snap_test (\
                  id SERIAL PRIMARY KEY, \
                  name TEXT NOT NULL, \
                  note TEXT)",
        },
        Migration {
            name: "index_snap_name",
            sql: "CREATE INDEX idx_snap_test_name ON snap_test (name)",
        },
    ];

    let pool = DB.open().await;
    run_migrations(
        &pool,
        &[MigrationNamespace::new("fuz_db_test_snapshot", MIGRATIONS)],
    )
    .await
    .unwrap();

    let client = pool.get().await.unwrap();

    // Determinism: two reads of the same DB state are byte-identical.
    let a = query_schema_snapshot(&client, "public", &[]).await.unwrap();
    let b = query_schema_snapshot(&client, "public", &[]).await.unwrap();
    assert_eq!(a, b, "snapshot must be deterministic");

    // Shape: the table and its columns are captured with correct nullability.
    let table = a.tables.get("snap_test").expect("snap_test present");
    assert!(table.columns.contains_key("id"));
    assert!(
        !table.columns.get("name").unwrap().is_nullable,
        "name is NOT NULL"
    );
    assert!(
        table.columns.get("note").unwrap().is_nullable,
        "note is nullable"
    );
    // SERIAL → int4 udt_name + a nextval default (not an IDENTITY column).
    let id = table.columns.get("id").unwrap();
    assert_eq!(id.udt_name, "int4");
    assert!(
        id.column_default
            .as_deref()
            .unwrap_or("")
            .contains("nextval")
    );
    assert!(!id.is_identity);

    // The PRIMARY KEY constraint is captured with the expanded kind.
    assert!(
        table.constraints.iter().any(|c| c.kind == "PRIMARY KEY"),
        "expected a PRIMARY KEY constraint, got {:?}",
        table.constraints
    );
    // The explicit index is captured (the PK's implicit index too).
    assert!(table.indexes.iter().any(|i| i.name == "idx_snap_test_name"));

    // SERIAL created a sequence.
    assert!(
        a.sequences
            .keys()
            .any(|k| k.starts_with("snap_test_id_seq")),
        "expected snap_test_id_seq, got {:?}",
        a.sequences.keys().collect::<Vec<_>>()
    );

    // The schema_version migration tracker is never present in `tables`.
    assert!(
        !a.tables.contains_key("schema_version"),
        "schema_version tracker must be excluded from tables"
    );

    // exclude_tables drops the table from the snapshot.
    let excluded = query_schema_snapshot(&client, "public", &["snap_test"])
        .await
        .unwrap();
    assert!(
        !excluded.tables.contains_key("snap_test"),
        "snap_test excluded"
    );

    drop(client);
}

/// Seed one `schema_version` row directly — a tracker history the runner would
/// never write (a renamed or binary-older chain, a `sequence` near the maximum).
async fn seed_tracker_row(pool: &Pool, namespace: &str, name: &str, sequence: i32) {
    execute_sql(
        pool,
        "INSERT INTO schema_version (namespace, name, sequence) VALUES ($1, $2, $3)",
        &[&namespace, &name, &sequence],
    )
    .await;
}

/// The tracker's `(name, sequence)` rows for `namespace`, sequence-ascending.
async fn tracker_rows(pool: &Pool, namespace: &str) -> Vec<(String, i32)> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT name, sequence FROM schema_version WHERE namespace = $1 ORDER BY sequence",
            &[&namespace],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get("name"), row.get("sequence")))
        .collect()
}

/// A migration with no `sequence` left is refused before its body runs, and
/// the chain rolls back: at once after a row at the maximum, or once an
/// earlier migration in the run takes the maximum.
#[tokio::test]
async fn run_migrations_refuses_a_migration_past_the_last_sequence() {
    const NAMESPACE: &str = "fuz_db_test_sequence_exhausted";
    const APPLIED: Migration = Migration {
        name: "m0",
        sql: "",
    };
    const CREATES: Migration = Migration {
        name: "creates",
        sql: "CREATE TABLE sequence_created (id INTEGER)",
    };
    // the body can't run, so reaching it would answer `Failed`
    const REFUSED: Migration = Migration {
        name: "refused",
        sql: "SELECT * FROM sequence_no_such_table",
    };
    const ONE_PENDING: &[Migration] = &[APPLIED, REFUSED];
    const TWO_PENDING: &[Migration] = &[APPLIED, CREATES, REFUSED];

    for (seeded, declared) in [(i32::MAX, ONE_PENDING), (i32::MAX - 1, TWO_PENDING)] {
        let pool = DB.open().await;
        // an empty chain creates the tracker
        run_migrations(&pool, &[]).await.unwrap();
        seed_tracker_row(&pool, NAMESPACE, "m0", seeded).await;

        let err = run_migrations(&pool, &[MigrationNamespace::new(NAMESPACE, declared)])
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                DbError::Migration(MigrationError::SequenceExhausted { namespace, name })
                    if namespace == NAMESPACE && name == REFUSED.name
            ),
            "last row at {seeded}: {err:?}"
        );
        assert_eq!(
            tracker_rows(&pool, NAMESPACE).await,
            [("m0".to_owned(), seeded)]
        );
        let client = pool.get().await.unwrap();
        let snapshot = query_schema_snapshot(&client, "public", &[]).await.unwrap();
        assert!(
            snapshot.tables.is_empty(),
            "the chain rolled back: {:?}",
            snapshot.tables.keys()
        );
    }
}

/// The maximum itself is a valid `sequence`: the last migration may take it.
#[tokio::test]
async fn run_migrations_records_the_last_sequence() {
    const NAMESPACE: &str = "fuz_db_test_sequence_last";
    const MIGRATIONS: &[Migration] = &[
        Migration {
            name: "m0",
            sql: "",
        },
        Migration {
            name: "m1",
            sql: "",
        },
    ];

    let pool = DB.open().await;
    run_migrations(&pool, &[]).await.unwrap();
    seed_tracker_row(&pool, NAMESPACE, "m0", i32::MAX - 1).await;

    let results = run_migrations(&pool, &[MigrationNamespace::new(NAMESPACE, MIGRATIONS)])
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].applied_names, ["m1"]);
    assert_eq!(
        tracker_rows(&pool, NAMESPACE).await,
        [("m0".to_owned(), i32::MAX - 1), ("m1".to_owned(), i32::MAX)]
    );
}

/// A table name outside the plain-identifier rule is counted, not refused: the
/// name reaches the `COUNT` quoted, an inner quote doubled.
#[tokio::test]
async fn query_db_status_counts_tables_whatever_their_name() {
    let pool = DB.open().await;
    execute_sql(&pool, r#"CREATE TABLE "my-table" (id INTEGER)"#, &[]).await;
    execute_sql(&pool, r#"INSERT INTO "my-table" (id) VALUES (1)"#, &[]).await;
    execute_sql(&pool, r#"CREATE TABLE "odd""name" (id INTEGER)"#, &[]).await;
    execute_sql(
        &pool,
        r#"INSERT INTO "odd""name" (id) VALUES (1), (2)"#,
        &[],
    )
    .await;

    let status = query_db_status(&pool, &[]).await.unwrap();

    let counts: Vec<(&str, i64)> = status
        .tables
        .iter()
        .map(|t| (t.name.as_str(), t.row_count))
        .collect();
    assert_eq!(counts, [("my-table", 1), ("odd\"name", 2)]);
}

/// A name the catalog has too counts `public`'s table: an unqualified read
/// would resolve to `pg_catalog`'s first.
#[tokio::test]
#[ignore = "postgres-only: resolves a bare name in `pg_catalog` first"]
async fn query_db_status_counts_the_public_table_a_catalog_name_shadows() {
    let pool = DB.postgres_only().open().await;
    execute_sql(&pool, "CREATE TABLE public.pg_am (id INTEGER)", &[]).await;
    execute_sql(&pool, "INSERT INTO public.pg_am (id) VALUES (1)", &[]).await;

    let status = query_db_status(&pool, &[]).await.unwrap();

    assert_eq!(status.tables.len(), 1, "{:?}", status.tables);
    assert_eq!(status.tables[0].name, "pg_am");
    assert_eq!(status.tables[0].row_count, 1);
}

#[tokio::test]
async fn query_db_status_reads_each_namespace_from_the_tracker() {
    const CLEAN: &[Migration] = &[Migration {
        name: "create_status_widget",
        sql: "CREATE TABLE status_widget (id INTEGER)",
    }];
    const TWO: &[Migration] = &[
        Migration {
            name: "m0",
            sql: "",
        },
        Migration {
            name: "m1",
            sql: "",
        },
    ];
    const RENAMED: &[Migration] = &[Migration {
        name: "full_cell_schema",
        sql: "",
    }];
    const NAMESPACES: &[&str] = &[
        "fuz_db_test_status_clean",
        "fuz_db_test_status_pending",
        "fuz_db_test_status_diverged",
        "fuz_db_test_status_older",
    ];

    let pool = DB.open().await;

    // The clean namespace migrates for real, which also creates the tracker.
    let clean_ns = MigrationNamespace::new("fuz_db_test_status_clean", CLEAN);
    run_migrations(&pool, &[clean_ns]).await.unwrap();
    execute_sql(
        &pool,
        "INSERT INTO status_widget (id) VALUES (1), (2), (3)",
        &[],
    )
    .await;
    seed_tracker_row(&pool, "fuz_db_test_status_pending", "m0", 0).await;
    seed_tracker_row(&pool, "fuz_db_test_status_diverged", "cell_v0", 0).await;
    for (sequence, name) in (0..).zip(["m0", "m1", "m2_unknown"]) {
        seed_tracker_row(&pool, "fuz_db_test_status_older", name, sequence).await;
    }

    let status = query_db_status(
        &pool,
        &[
            clean_ns,
            MigrationNamespace::new("fuz_db_test_status_pending", TWO),
            MigrationNamespace::new("fuz_db_test_status_diverged", RENAMED),
            MigrationNamespace::new("fuz_db_test_status_older", TWO),
        ],
    )
    .await
    .unwrap();

    // Look up by name: the status lists every table the chains created.
    assert_eq!(status.table_count, status.tables.len());
    let widget = status
        .tables
        .iter()
        .find(|t| t.name == "status_widget")
        .expect("status_widget listed");
    assert_eq!(widget.row_count, 3);
    assert!(status.tables.iter().any(|t| t.name == "schema_version"));

    let namespaces: Vec<&str> = status
        .migrations
        .iter()
        .map(|m| m.namespace.as_str())
        .collect();
    assert_eq!(namespaces, NAMESPACES, "in the order passed");
    let [clean_m, pending_m, diverged_m, older_m] = status.migrations.as_slice() else {
        panic!("one status per namespace");
    };
    assert!(clean_m.up_to_date);
    assert_eq!(clean_m.applied_names, ["create_status_widget"]);
    assert_eq!(clean_m.divergence, None);
    assert!(!pending_m.up_to_date);
    assert_eq!(pending_m.pending_names, ["m1"]);
    assert_eq!(pending_m.divergence, None);
    assert!(!diverged_m.up_to_date);
    assert_eq!(
        diverged_m.divergence,
        Some(Divergence::NameMismatch {
            position: 0,
            applied: "cell_v0".to_owned(),
            expected: "full_cell_schema".to_owned(),
        })
    );
    assert!(!older_m.up_to_date);
    assert!(older_m.pending_names.is_empty());
    assert_eq!(
        older_m.divergence,
        Some(Divergence::BinaryOlder {
            declared: 2,
            unknown: vec!["m2_unknown".to_owned()],
        })
    );

    // The migrations section renders from the tracker alone, so it pins exactly
    // even though the table list above it depends on what else is in the DB.
    let report = format_db_status(&status);
    let (_, migrations) = report
        .split_once("  migrations:\n")
        .expect("migrations header");
    assert_eq!(
        migrations,
        "    fuz_db_test_status_clean     up-to-date   1/1  latest: create_status_widget
    fuz_db_test_status_pending   PENDING 1    1/2  latest: m0
                                   pending: m1
    fuz_db_test_status_diverged  DIVERGED     1/1  latest: cell_v0
                                   diverged: position 0: database has `cell_v0`, code has `full_cell_schema`
    fuz_db_test_status_older     DIVERGED     3/2  latest: m2_unknown
                                   diverged: database has 3 applied but code declares 2 (binary older than database)
"
    );
}

/// A fresh database has no `schema_version` at all, so the reader meets every
/// namespace pending.
#[tokio::test]
async fn query_db_status_without_a_tracker_pends_every_namespace() {
    const FRESH: &[Migration] = &[
        Migration {
            name: "m0",
            sql: "",
        },
        Migration {
            name: "m1",
            sql: "",
        },
    ];
    let pool = DB.open().await;
    let status = query_db_status(&pool, &[MigrationNamespace::new("fresh", FRESH)]).await;
    let status = status.unwrap();

    assert_eq!(status.table_count, 0);
    assert!(status.tables.is_empty());
    let [fresh] = status.migrations.as_slice() else {
        panic!("one status per namespace");
    };
    assert!(fresh.applied_names.is_empty());
    assert_eq!(fresh.pending_names, ["m0", "m1"]);
    assert!(!fresh.up_to_date);
    assert_eq!(fresh.divergence, None);

    assert_eq!(
        format_db_status(&status),
        "  tables: 0

  migrations:
    fresh  PENDING 2    0/2  latest: (none)
             pending: m0, m1
"
    );
}

/// A pool on `url` of `max_size` clients under `session_timeouts`.
fn pool_with_timeouts(
    url: &str,
    max_size: usize,
    session_timeouts: fuz_db::SessionTimeouts,
) -> Pool {
    fuz_db::create_pool(
        url,
        &fuz_db::PoolOptions {
            max_size: std::num::NonZeroUsize::new(max_size).unwrap(),
            session_timeouts,
            ..fuz_db::PoolOptions::default()
        },
    )
    .unwrap()
}

const QUARTER_SECOND: std::time::Duration = std::time::Duration::from_millis(250);

/// The defaults, each test overriding what it makes run out.
const TIMEOUTS: fuz_db::SessionTimeouts = fuz_db::DEFAULT_SESSION_TIMEOUTS;

#[tokio::test]
#[ignore = "postgres-only: SHOW of the timeouts"]
async fn a_pooled_session_holds_the_default_timeouts_through_a_reset() {
    let db = DB.postgres_only().open().await;
    let pool = pool_with_timeouts(db.url(), 1, TIMEOUTS);
    let client = pool.get().await.unwrap();
    // what `RESET` and `DISCARD ALL` return to, so no handler can shed them
    client
        .batch_execute("SET statement_timeout = 0; SET lock_timeout = 0; RESET ALL")
        .await
        .unwrap();
    for (name, value) in [
        ("statement_timeout", "30s"),
        ("lock_timeout", "10s"),
        ("idle_in_transaction_session_timeout", "30s"),
    ] {
        let row = client
            .query_one(&format!("SHOW {name}"), &[])
            .await
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), value, "{name}");
    }
}

#[tokio::test]
#[ignore = "postgres-only: pg_sleep and an enforced statement_timeout"]
async fn a_statement_past_its_timeout_fails_and_leaves_the_client_usable() {
    let db = DB.postgres_only().open().await;
    let pool = pool_with_timeouts(
        db.url(),
        1,
        fuz_db::SessionTimeouts {
            statement: QUARTER_SECOND,
            ..TIMEOUTS
        },
    );
    let err = pool
        .get()
        .await
        .unwrap()
        .execute("SELECT pg_sleep(30)", &[])
        .await
        .expect_err("the statement is ended");
    assert_eq!(sqlstate_in_chain(&err), Some("57014"));
    assert!(fuz_db::is_db_timeout_in_chain(&err));
    assert!(fuz_db::is_db_timeout_in_chain(&DbError::from(err)));
    pool.get()
        .await
        .unwrap()
        .query_one("SELECT 1", &[])
        .await
        .unwrap();
}

#[derive(Debug, thiserror::Error)]
enum Transparent {
    #[error(transparent)]
    Db(tokio_postgres::Error),
}

#[derive(Debug, thiserror::Error)]
enum Twice {
    #[error(transparent)]
    Inner(Transparent),
}

#[tokio::test]
async fn a_lock_wait_past_its_timeout_fails() {
    let db = DB.open().await;
    let mut holder = db.get().await.unwrap();
    holder
        .batch_execute("CREATE TABLE held (id INTEGER PRIMARY KEY); INSERT INTO held VALUES (1)")
        .await
        .unwrap();
    let tx = holder.transaction().await.unwrap();
    tx.execute("UPDATE held SET id = id", &[]).await.unwrap();

    let pool = pool_with_timeouts(
        db.url(),
        1,
        fuz_db::SessionTimeouts {
            lock: QUARTER_SECOND,
            ..TIMEOUTS
        },
    );
    let err = pool
        .get()
        .await
        .unwrap()
        .execute("UPDATE held SET id = id", &[])
        .await
        .expect_err("the wait is ended");
    assert_eq!(sqlstate_in_chain(&err), Some("55P03"));
    assert!(fuz_db::is_db_timeout_in_chain(&err));
    // a transparent wrapper's `source()` skips the driver error it wraps, at
    // every depth (`CellError`, and a consumer's wrapper of that)
    let err = Transparent::Db(err);
    assert_eq!(sqlstate_in_chain(&err), Some("55P03"));
    assert!(fuz_db::is_db_timeout_in_chain(&err));
    assert!(fuz_db::is_db_timeout_in_chain(&Twice::Inner(err)));
    drop(tx);
}

/// No other failure reads as a timeout, or as an unavailable database.
#[tokio::test]
async fn a_failed_statement_is_not_a_timeout() {
    let db = DB.open().await;
    let client = db.get().await.unwrap();
    let err = client
        .execute("SELECT 1 FROM absent", &[])
        .await
        .unwrap_err();
    assert_eq!(sqlstate_in_chain(&err), Some("42P01"));
    assert!(!fuz_db::is_db_timeout_in_chain(&err));
    assert!(!fuz_db::is_db_deadlock_in_chain(&err));
    assert!(!fuz_db::is_db_unavailable_in_chain(&err));
}

/// A deadlock's victim reads as an unavailable database (the 503), not as a
/// timeout. Raised by hand: the SQLSTATE is the server's, whatever raised it.
#[tokio::test]
#[ignore = "postgres-only: a raised SQLSTATE"]
async fn a_deadlock_is_an_unavailable_database() {
    let db = DB.postgres_only().open().await;
    let client = db.get().await.unwrap();
    let err = client
        .batch_execute("DO $$ BEGIN RAISE EXCEPTION 'deadlock' USING ERRCODE = '40P01'; END $$")
        .await
        .unwrap_err();
    assert_eq!(sqlstate_in_chain(&err), Some("40P01"));
    assert!(fuz_db::is_db_deadlock_in_chain(&err));
    assert!(fuz_db::is_db_unavailable_in_chain(&DbError::from(err)));
}

#[test]
fn a_failed_checkout_is_an_unavailable_database() {
    let err = DbError::from(deadpool_postgres::PoolError::Closed);
    assert!(fuz_db::is_db_unavailable_in_chain(&err));
    assert!(!fuz_db::is_db_timeout_in_chain(&err));
}

#[tokio::test]
#[ignore = "postgres-only: an enforced idle_in_transaction_session_timeout"]
async fn an_idle_transaction_is_ended_and_its_client_never_reused() {
    let db = DB.postgres_only().open().await;
    let pool = pool_with_timeouts(
        db.url(),
        1,
        fuz_db::SessionTimeouts {
            idle_in_transaction: QUARTER_SECOND,
            ..TIMEOUTS
        },
    );
    let pid = async |client: &fuz_db::PoolClient| -> i32 {
        client
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0)
    };
    let mut client = pool.get().await.unwrap();
    let ended = pid(&client).await;
    let tx = client.transaction().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let err = commit_checked(tx).await.expect_err("the session is gone");
    // The server's `25P03` is not what the statement after it reports, so this
    // answers as any lost connection does.
    assert!(!fuz_db::is_db_timeout_in_chain(&err), "{err:?}");
    drop(client);

    let client = pool.get().await.expect("a pool of one connects afresh");
    assert_ne!(pid(&client).await, ended);
}

/// The runner outlives each of the pool's limits, and its settings stay off
/// the pool's own clients.
#[tokio::test]
#[ignore = "postgres-only: pg_sleep and enforced timeouts"]
async fn migrations_are_exempt_from_the_pool_timeouts() {
    const MIGRATIONS: &[Migration] = &[Migration {
        name: "slow",
        sql: "SELECT pg_sleep(1); CREATE TABLE slow_migration (id INT)",
    }];
    const NAMESPACE: &str = "fuz_db_test_exempt";
    let db = DB.postgres_only().open().await;
    let pool = pool_with_timeouts(
        db.url(),
        1,
        fuz_db::SessionTimeouts {
            statement: QUARTER_SECOND,
            lock: QUARTER_SECOND,
            idle_in_transaction: QUARTER_SECOND,
        },
    );
    // Two boots at once: the second waits on the first's advisory lock, past
    // the pool's lock and statement limits.
    let namespaces = [MigrationNamespace::new(NAMESPACE, MIGRATIONS)];
    let other = pool_with_timeouts(db.url(), 1, TIMEOUTS);
    let (a, b) = tokio::join!(
        run_migrations(&pool, &namespaces),
        run_migrations(&other, &namespaces)
    );
    let applied = [a.unwrap().len(), b.unwrap().len()];
    assert_eq!(applied.iter().sum::<usize>(), 1, "{applied:?}");

    let client = pool.get().await.unwrap();
    let row = client
        .query_one("SHOW statement_timeout", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "250ms");
}

#[tokio::test]
#[ignore = "postgres-only: an enforced lock_timeout on an advisory lock"]
async fn baseline_is_exempt_from_the_pool_timeouts() {
    const NAMESPACE: &str = "fuz_db_test_baseline_wait";
    // djb2 of the namespace, sign-extended (`namespace_lock_key`).
    const KEY: i64 = 393_288_948;
    const MIGRATIONS: &[Migration] = &[Migration {
        name: "a",
        sql: "SELECT 1",
    }];
    let db = DB.postgres_only().open().await;
    let mut holder = db.get().await.unwrap();
    let tx = holder.transaction().await.unwrap();
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&KEY])
        .await
        .unwrap();
    let pool = pool_with_timeouts(
        db.url(),
        1,
        fuz_db::SessionTimeouts {
            statement: QUARTER_SECOND,
            lock: QUARTER_SECOND,
            ..TIMEOUTS
        },
    );
    let run = tokio::spawn(async move {
        baseline(
            &pool,
            &MigrationNamespace::new(NAMESPACE, MIGRATIONS),
            &["a"],
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(!run.is_finished(), "it waits past the pool's limits");
    tx.commit().await.unwrap();
    run.await
        .unwrap()
        .expect("baseline after the holder commits");
}

/// How a probe find pages `page_probe`.
#[derive(Debug, Clone, Copy)]
enum ProbeFind {
    /// By `created_at`, then an id of the kind.
    Id(fuz_db::find_page::FindPageIdKind),
    /// By `created_at`, id, then name, as an edge find pages.
    Edge,
}

/// One page of `page_probe`'s names: the find-page SQL as a paged query uses it.
async fn probe_page(
    client: &deadpool_postgres::Object,
    find: ProbeFind,
    direction: fuz_db::find_page::FindPageDirection,
    limit: usize,
    cursor: Option<&str>,
) -> fuz_db::find_page::FindPage<String> {
    use fuz_db::find_page::{
        FindPageCursorGrammar, FindPageIdKind, FindPageNaturalColumns, FindPageNaturalKind,
        FindPageNaturalParams, FindPageNaturalPosition, FindPagePosition, find_page_key_after_sql,
        find_page_key_order_sql, find_page_micros_sql, find_page_natural_after_sql,
        find_page_natural_order_sql, to_find_page, to_find_page_natural,
    };
    const TAGS: &[&str] = &["probe_cd"];
    let (after_sql, order) = match find {
        ProbeFind::Id(id_kind) => (
            find_page_key_after_sql("p.created_at", "p.id", 2, 3, id_kind, direction),
            find_page_key_order_sql("p.created_at", "p.id", direction),
        ),
        ProbeFind::Edge => (
            find_page_natural_after_sql(
                FindPageNaturalColumns {
                    edge: Some(("p.created_at", "p.id")),
                    key: "p.name",
                },
                FindPageNaturalParams {
                    edge: Some((2, 3)),
                    key: 4,
                },
                direction,
            ),
            find_page_natural_order_sql("p.created_at", "p.id", "p.name", direction),
        ),
    };
    // a cursor that does not parse panics here, never reads as the first page
    let after: Option<(FindPagePosition, Option<String>)> = cursor.map(|c| {
        match find {
            ProbeFind::Id(id_kind) => FindPageCursorGrammar::new(TAGS, id_kind)
                .parse(c)
                .map(|(_, p)| (p, None)),
            ProbeFind::Edge => {
                FindPageCursorGrammar::edge(TAGS, FindPageIdKind::Uuid, FindPageNaturalKind::Name)
                    .parse_natural(c)
                    .and_then(|(_, p)| Some((p.edge?, Some(p.key))))
            }
        }
        .unwrap()
    });
    let fetch = i64::try_from(limit + 1).unwrap();
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![&fetch];
    if let Some((position, key)) = &after {
        params.push(&position.micros);
        params.push(&position.id);
        if let Some(key) = key {
            params.push(key);
        }
    }
    let sql = format!(
        "SELECT p.id::text, {micros}, p.name FROM page_probe p {filter} ORDER BY {order} LIMIT $1",
        micros = find_page_micros_sql("p"),
        filter = if after.is_some() {
            format!("WHERE {after_sql}")
        } else {
            String::new()
        },
    );
    let rows = client.query(&sql, &params).await.unwrap();
    let rows = rows.iter().map(|r| {
        let id: String = r.get(0);
        let position = FindPagePosition {
            micros: r.get(1),
            id: id.clone(),
        };
        (id, position, r.get::<_, String>(2))
    });
    match find {
        ProbeFind::Id(_) => {
            to_find_page(rows.map(|(_, p, name)| (name, p)).collect(), limit, TAGS[0]).unwrap()
        }
        ProbeFind::Edge => to_find_page_natural(
            rows.map(|(_, p, key)| {
                let edge = Some(p);
                (key.clone(), FindPageNaturalPosition { edge, key })
            })
            .collect(),
            limit,
            TAGS[0],
            FindPageNaturalKind::Name,
        )
        .unwrap(),
    }
}

/// Create `page_probe`, its ids of `id_type`, with a row named `probe_<index>`
/// at each instant.
async fn seed_page_probe(
    client: &deadpool_postgres::Object,
    id_type: &str,
    rows: &[(String, String)],
) {
    client
        .batch_execute(&format!(
            "DROP TABLE IF EXISTS page_probe;
             CREATE TABLE page_probe (
                 id {id_type} NOT NULL, created_at TIMESTAMPTZ NOT NULL, name TEXT PRIMARY KEY
             )"
        ))
        .await
        .unwrap();
    for (i, (id, at)) in rows.iter().enumerate() {
        client
            .execute(
                &format!(
                    "INSERT INTO page_probe VALUES ($1::text::{id_type}, $2::text::timestamptz, $3)"
                ),
                &[id, at, &format!("probe_{i}")],
            )
            .await
            .unwrap();
    }
}

/// Every `page_probe` name, in the order both finds page.
async fn all_probe_names(
    client: &deadpool_postgres::Object,
    direction: fuz_db::find_page::FindPageDirection,
) -> Vec<String> {
    let dir = direction.sql();
    client
        .query(
            &format!(
                "SELECT name FROM page_probe
                 ORDER BY created_at {dir}, id {dir}, name COLLATE \"C\" {dir}"
            ),
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
}

const PAGE_DIRECTIONS: [fuz_db::find_page::FindPageDirection; 2] = [
    fuz_db::find_page::FindPageDirection::Desc,
    fuz_db::find_page::FindPageDirection::Asc,
];

/// Walk `page_probe`, its ids of `id_type` made by `new_id`, at several page
/// sizes and in both directions, asserting each walk visits every row once, in
/// order. The rows share a `created_at` to the microsecond or are one
/// microsecond apart, at points in the cursor's range up to its last instant.
/// Of an edge find's, some share their id too, so only the name tells them
/// apart.
async fn walk_page_probe(find: ProbeFind, id_type: &str, new_id: fn() -> String) {
    let pool = DB.open().await;
    let client = pool.get().await.unwrap();
    for (second, fractions) in [
        (
            "2026-01-01T00:00:00",
            [
                ".000002", ".000002", ".000002", ".000001", ".000001", "", ".000003",
            ],
        ),
        // .740992 is 2^53 microseconds, and a double holds only the even ones
        // after it
        (
            "2255-06-05T23:47:34",
            [
                ".740991", ".740992", ".740993", ".740993", ".740994", ".740995", ".740997",
            ],
        ),
        (
            "9999-12-31T23:59:59",
            [
                ".999999", ".999999", ".999998", ".999984", ".999983", ".999967", ".999966",
            ],
        ),
    ] {
        let mut rows = fractions.map(|fraction| (new_id(), format!("{second}{fraction}Z")));
        if matches!(find, ProbeFind::Edge) {
            // each instant list has a pair at one instant here
            for (from, to) in [(0, 1), (2, 3)] {
                let id = rows[from].0.clone();
                rows[to].0 = id;
            }
        }
        seed_page_probe(&client, id_type, &rows).await;
        for direction in PAGE_DIRECTIONS {
            let expected = all_probe_names(&client, direction).await;
            assert_eq!(expected.len(), rows.len());
            for limit in [1, 2, 3, 7, 8] {
                let case = format!("{second}, {direction:?}, limit {limit}");
                let mut seen = Vec::new();
                let mut cursor: Option<String> = None;
                for _ in 0..10 {
                    let page = probe_page(&client, find, direction, limit, cursor.as_deref()).await;
                    assert!(page.rows.len() <= limit);
                    seen.extend(page.rows);
                    cursor = page.next_cursor;
                    if cursor.is_none() {
                        break;
                    }
                }
                assert_eq!(cursor, None, "{case}: the walk ends");
                assert_eq!(seen, expected, "{case}");
            }
        }
    }
}

fn new_uuid_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Two UUIDs' hex, 64 lowercase digits, as a digest's.
fn new_digest_id() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// A walk over UUID-keyed rows visits each row once, in order. Twin of
/// `fuz_app`'s `find_page.db.test.ts`.
#[tokio::test]
async fn a_find_page_walk_visits_every_row_once_in_order() {
    let find = ProbeFind::Id(fuz_db::find_page::FindPageIdKind::Uuid);
    walk_page_probe(find, "uuid", new_uuid_id).await;
}

/// The same walk over digest-keyed rows, as `auth_session`'s are.
#[tokio::test]
async fn a_find_page_walk_over_digest_ids_visits_every_row_once_in_order() {
    let find = ProbeFind::Id(fuz_db::find_page::FindPageIdKind::Hash);
    walk_page_probe(find, "text", new_digest_id).await;
}

/// The same walk as an edge find pages.
#[tokio::test]
async fn a_find_page_walk_over_edges_visits_every_row_once_in_order() {
    walk_page_probe(ProbeFind::Edge, "uuid", new_uuid_id).await;
}

/// Past the largest cursor an ascending page is empty, and a descending one
/// holds the rest, the row at that last instant left out.
#[tokio::test]
async fn the_largest_find_page_cursor_reads_a_page() {
    use fuz_db::find_page::{FIND_PAGE_MICROS_MAX, FindPageIdKind};
    let pool = DB.open().await;
    let client = pool.get().await.unwrap();
    let last = new_uuid_id();
    let rows = [
        (new_uuid_id(), "2026-01-01T00:00:00Z".to_owned()),
        (last.clone(), "9999-12-31T23:59:59.999999Z".to_owned()),
    ];
    seed_page_probe(&client, "uuid", &rows).await;
    for (find, key_segment) in [
        (ProbeFind::Id(FindPageIdKind::Uuid), ""),
        (ProbeFind::Edge, ".probe_1"),
    ] {
        let largest = format!("v1.probe_cd.{FIND_PAGE_MICROS_MAX}.{last}{key_segment}");
        for (direction, expected) in PAGE_DIRECTIONS
            .into_iter()
            .zip([vec!["probe_0".to_owned()], Vec::new()])
        {
            let page = probe_page(&client, find, direction, 5, Some(&largest)).await;
            assert_eq!(page.rows, expected, "{find:?}, {direction:?}");
            assert_eq!(page.next_cursor, None, "{find:?}, {direction:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

const SUM_NS: &str = "fuz_db_test_checksums";
const RAN: &[Migration] = &[
    Migration {
        name: "m0",
        sql: "SELECT 1",
    },
    Migration {
        name: "m1",
        sql: "SELECT 1",
    },
];
/// [`RAN`] with `m1` edited, and an entry pending after it.
const EDITED: &[Migration] = &[
    RAN[0],
    Migration {
        name: "m1",
        sql: "SELECT 1 -- edited",
    },
    Migration {
        name: "m2",
        sql: "CREATE TABLE fuz_db_test_checksums_t (id INT)",
    },
];

/// The recorded checksums for [`SUM_NS`], sequence-ascending.
async fn checksums(pool: &Pool) -> Vec<Option<String>> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT checksum FROM schema_version WHERE namespace = $1 ORDER BY sequence",
            &[&SUM_NS],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("checksum"))
        .collect()
}

async fn has_checksum_column(pool: &Pool) -> bool {
    pool.get()
        .await
        .unwrap()
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_name = 'schema_version' AND column_name = 'checksum') AS e",
            &[],
        )
        .await
        .unwrap()
        .get("e")
}

#[tokio::test]
async fn every_apply_records_its_checksum_and_a_second_boot_writes_nothing() {
    let db = DB.open().await;
    let pool: &Pool = &db;
    let ns = MigrationNamespace::new(SUM_NS, EDITED);
    run_migrations(pool, &[ns]).await.unwrap();
    let recorded: Vec<Option<String>> = EDITED
        .iter()
        .map(|m| Some(migration_checksum(m.sql)))
        .collect();
    assert_eq!(checksums(pool).await, recorded);
    assert!(run_migrations(pool, &[ns]).await.unwrap().is_empty());
    assert_eq!(checksums(pool).await, recorded);
}

#[tokio::test]
async fn an_edited_entry_refuses_an_append_only_namespace_before_anything_pending() {
    let db = DB.open().await;
    let pool: &Pool = &db;
    run_migrations(pool, &[MigrationNamespace::new(SUM_NS, RAN)])
        .await
        .unwrap();
    let edited = MigrationNamespace::new(SUM_NS, EDITED);
    let err = run_migrations(pool, &[edited]).await.unwrap_err();
    let expected = Divergence::ChecksumMismatch(ChecksumMismatch {
        position: 1,
        name: "m1".to_owned(),
        applied: migration_checksum("SELECT 1"),
        expected: migration_checksum("SELECT 1 -- edited"),
    });
    assert!(
        matches!(
            &err,
            DbError::Migration(MigrationError::Diverged { namespace, divergence })
                if namespace == SUM_NS && *divergence == expected
        ),
        "{err}"
    );
    assert_eq!(tracker_rows(pool, SUM_NS).await.len(), 2);

    let status = query_db_status(pool, &[edited]).await.unwrap();
    assert_eq!(status.migrations[0].divergence.as_ref(), Some(&expected));
}

#[tokio::test]
async fn an_editable_namespace_warns_once_per_edited_entry_each_boot() {
    let db = DB.open().await;
    let pool: &Pool = &db;
    run_migrations(pool, &[MigrationNamespace::new(SUM_NS, RAN).editable()])
        .await
        .unwrap();
    let ns = MigrationNamespace::new(SUM_NS, EDITED).editable();
    let log = LogCapture::start();
    let results = run_migrations(pool, &[ns]).await.unwrap();
    assert_eq!(results[0].applied_names, ["m2"]);
    // the edit is never recorded, so the next boot warns again
    assert!(run_migrations(pool, &[ns]).await.unwrap().is_empty());
    let warnings = log.at(tracing::Level::WARN);
    assert_eq!(warnings.len(), 2, "{warnings:#?}");
    for warning in warnings {
        assert!(
            warning.message.starts_with(
                "migration namespace \"fuz_db_test_checksums\": applied[1] (\"m1\") is recorded with checksum"
            ),
            "{warning}"
        );
    }
    assert_eq!(
        checksums(pool).await[1].as_deref(),
        Some(migration_checksum("SELECT 1").as_str())
    );

    let status = query_db_status(pool, &[ns]).await.unwrap();
    assert!(status.migrations[0].up_to_date);
    assert_eq!(status.migrations[0].edited.len(), 1);
}

#[tokio::test]
async fn a_row_without_a_checksum_passes_and_is_never_given_one() {
    let db = DB.open().await;
    let pool: &Pool = &db;
    run_migrations(pool, &[MigrationNamespace::new(SUM_NS, RAN)])
        .await
        .unwrap();
    execute_sql(
        pool,
        "UPDATE schema_version SET checksum = NULL WHERE name = 'm1'",
        &[],
    )
    .await;
    run_migrations(pool, &[MigrationNamespace::new(SUM_NS, EDITED)])
        .await
        .unwrap();
    assert_eq!(
        checksums(pool).await,
        [
            Some(migration_checksum(RAN[0].sql)),
            None,
            Some(migration_checksum(EDITED[2].sql))
        ]
    );
}

/// Makes the tracker one created before the column, with both [`RAN`] rows.
async fn old_tracker(pool: &Pool) {
    run_migrations(pool, &[MigrationNamespace::new(SUM_NS, RAN)])
        .await
        .unwrap();
    execute_sql(pool, "ALTER TABLE schema_version DROP COLUMN checksum", &[]).await;
}

/// The hand steps of `fuz_app/docs/migrations.md` § Accept an edited migration,
/// on a tracker without the column: the next boot takes the row as the code's.
#[tokio::test]
async fn a_checksum_set_by_hand_is_the_text_the_row_is_accepted_as() {
    let db = DB.open().await;
    let pool: &Pool = &db;
    old_tracker(pool).await;
    let accepted = migration_checksum(EDITED[1].sql);
    execute_sql(
        pool,
        &format!(
            "ALTER TABLE schema_version ADD COLUMN IF NOT EXISTS checksum TEXT;
             UPDATE schema_version SET checksum = '{accepted}'
             WHERE namespace = '{SUM_NS}' AND name = 'm1'"
        ),
        &[],
    )
    .await;
    run_migrations(pool, &[MigrationNamespace::new(SUM_NS, EDITED)])
        .await
        .unwrap();
    assert_eq!(
        checksums(pool).await,
        [
            None,
            Some(accepted),
            Some(migration_checksum(EDITED[2].sql))
        ]
    );
}

#[tokio::test]
#[ignore = "postgres-only: pglet has one schema"]
async fn another_schemas_tracker_does_not_stand_in_for_this_ones_column() {
    let db = DB.postgres_only().open().await;
    let pool: &Pool = &db;
    old_tracker(pool).await;
    execute_sql(
        pool,
        "CREATE SCHEMA migrate_other;
         CREATE TABLE migrate_other.schema_version (checksum TEXT)",
        &[],
    )
    .await;
    run_migrations(pool, &[MigrationNamespace::new(SUM_NS, EDITED)])
        .await
        .unwrap();
    assert_eq!(
        checksums(pool).await,
        [None, None, Some(migration_checksum(EDITED[2].sql))]
    );
}

#[tokio::test]
async fn baseline_records_no_checksum() {
    let db = DB.open().await;
    let pool: &Pool = &db;
    baseline(pool, &MigrationNamespace::new(SUM_NS, RAN), &["m0", "m1"])
        .await
        .unwrap();
    assert_eq!(checksums(pool).await, [None, None]);
}

#[tokio::test]
async fn a_tracker_without_the_column_reads_and_gains_it_from_a_runner() {
    let db = DB.open().await;
    let pool: &Pool = &db;
    run_migrations(pool, &[MigrationNamespace::new(SUM_NS, RAN)])
        .await
        .unwrap();
    execute_sql(pool, "ALTER TABLE schema_version DROP COLUMN checksum", &[]).await;
    let ns = MigrationNamespace::new(SUM_NS, EDITED);

    let status = query_db_status(pool, &[ns]).await.unwrap();
    assert_eq!(status.migrations[0].divergence, None);
    assert!(
        !has_checksum_column(pool).await,
        "the reader leaves it without"
    );

    run_migrations(pool, &[ns]).await.unwrap();
    assert_eq!(
        checksums(pool).await,
        [None, None, Some(migration_checksum(EDITED[2].sql))]
    );
}

/// `SHARE` conflicts with a writer's lock and with an `ALTER`'s, not with a
/// reader's.
#[tokio::test]
#[ignore = "postgres-only: `LOCK TABLE` and `xmin`"]
async fn a_boot_with_nothing_pending_takes_no_write_lock_on_the_tracker() {
    const VERSIONS: &str =
        "SELECT string_agg(name || ':' || xmin::text, ',' ORDER BY namespace, sequence) AS v
                            FROM schema_version";
    let db = DB.postgres_only().open().await;
    let pool: &Pool = &db;
    let ns = MigrationNamespace::new(SUM_NS, RAN);
    run_migrations(pool, &[ns]).await.unwrap();

    let mut client = pool.get().await.unwrap();
    let before: String = client.query_one(VERSIONS, &[]).await.unwrap().get("v");
    let holder = client.transaction().await.unwrap();
    holder
        .batch_execute("LOCK TABLE schema_version IN SHARE MODE")
        .await
        .unwrap();
    let results = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_migrations(pool, &[ns]),
    )
    .await
    .expect("the boot waited on a lock")
    .unwrap();
    assert!(results.is_empty());
    holder.rollback().await.unwrap();
    let after: String = client.query_one(VERSIONS, &[]).await.unwrap().get("v");
    assert_eq!(before, after, "a row was rewritten");
}

#[tokio::test]
#[ignore = "postgres-only: lock waits"]
async fn two_boots_add_the_column_at_once_behind_a_chain_holding_the_tracker() {
    let db = DB.postgres_only().open().await;
    let pool: &Pool = &db;
    let ns = MigrationNamespace::new(SUM_NS, RAN);
    run_migrations(pool, &[ns]).await.unwrap();
    execute_sql(pool, "ALTER TABLE schema_version DROP COLUMN checksum", &[]).await;

    let mut client = pool.get().await.unwrap();
    let holder = client.transaction().await.unwrap();
    // what a runner from before the column does inside its chain
    holder
        .execute(
            "INSERT INTO schema_version (namespace, name, sequence) VALUES ('other', 'm', 0)",
            &[],
        )
        .await
        .unwrap();
    let boots: Vec<_> = (0..2)
        .map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move { run_migrations(&pool, &[ns]).await })
        })
        .collect();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let waiting: i64 = holder
                .query_one(
                    "SELECT count(*) AS n FROM pg_locks
                     WHERE relation = 'schema_version'::regclass
                       AND mode = 'AccessExclusiveLock' AND NOT granted",
                    &[],
                )
                .await
                .unwrap()
                .get("n");
            if waiting == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("both boots wait to add the column");
    holder.commit().await.unwrap();
    for boot in boots {
        assert!(boot.await.unwrap().unwrap().is_empty());
    }
    assert!(has_checksum_column(pool).await);
}
