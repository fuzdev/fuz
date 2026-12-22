//! One statement on a connection of its own, for a test that seeds a row or
//! reads one back.

#![expect(
    clippy::panic,
    reason = "a test harness: a failed statement panics loudly naming its SQL, and the in-tests carve-out doesn't reach a library module"
)]

use std::panic::Location;

use fuz_db::Pool;
use fuz_sys::cli::format_error_chain;
use tokio_postgres::SimpleQueryMessage;
use tokio_postgres::types::{FromSqlOwned, ToSql};

/// The one value of the one row `sql` answers, read on a fresh checkout.
///
/// A nullable value reads as `Option<T>`. A test inside a transaction, or one
/// that keeps a session's settings or locks, queries its own client instead.
///
/// # Panics
///
/// Naming the caller, `sql`, and the cause: no connection, a failed query,
/// any number of rows or columns but one, or a value that isn't a `T`.
#[track_caller]
pub fn query_scalar<T: FromSqlOwned>(
    pool: &Pool,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
) -> impl Future<Output = T> {
    let caller = Location::caller();
    async move {
        let read = async {
            let row = pool.get().await?.query_one(sql, params).await?;
            if row.len() != 1 {
                return Err(format!("{} columns where one was read", row.len()).into());
            }
            Ok(row.try_get(0)?)
        };
        read.await.unwrap_or_else(|e: Cause| fail(caller, sql, &*e))
    }
}

/// Run `sql` on a fresh checkout, answering how many rows it affected, or
/// returned for a `SELECT`.
///
/// Without `params`, `sql` may be several statements separated by `;`, and
/// the count is their sum. With them it is one.
///
/// # Panics
///
/// Naming the caller, `sql`, and the cause: no connection, or a failed
/// statement.
#[track_caller]
pub fn execute_sql(
    pool: &Pool,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
) -> impl Future<Output = u64> {
    let caller = Location::caller();
    async move {
        let run = async {
            let client = pool.get().await?;
            if !params.is_empty() {
                return Ok(client.execute(sql, params).await?);
            }
            // the extended protocol takes one statement
            let messages = client.simple_query(sql).await?;
            Ok(messages
                .iter()
                .map(|message| match message {
                    SimpleQueryMessage::CommandComplete(rows) => *rows,
                    _ => 0,
                })
                .sum())
        };
        run.await.unwrap_or_else(|e: Cause| fail(caller, sql, &*e))
    }
}

type Cause = Box<dyn std::error::Error + Send + Sync>;

fn fail(caller: &Location<'_>, sql: &str, error: &(dyn std::error::Error + Send + Sync)) -> ! {
    panic!("{caller}: {}\n  in: {sql}", format_error_chain(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TestDb, TestEngine, TestingDbOptions};

    async fn probe_db() -> TestDb {
        TestingDbOptions {
            suite: "fuz_testing",
            migrations: &[],
            setup_sql: Some("CREATE TABLE probe (id int PRIMARY KEY, note text)"),
            engine: TestEngine::Any,
        }
        .open()
        .await
    }

    #[tokio::test]
    async fn a_statement_writes_and_a_scalar_reads_back() {
        let db = probe_db().await;
        let inserted = execute_sql(
            &db,
            "INSERT INTO probe VALUES (1, 'one'); INSERT INTO probe VALUES (2, NULL), (3, NULL)",
            &[],
        )
        .await;
        assert_eq!(inserted, 3, "the statements' sum");
        let updated = execute_sql(
            &db,
            "UPDATE probe SET note = $1 WHERE id = $2",
            &[&"two", &2],
        );
        assert_eq!(updated.await, 1);
        let note = "SELECT note FROM probe WHERE id = $1";
        assert_eq!(query_scalar::<String>(&db, note, &[&2]).await, "two");
        assert_eq!(query_scalar::<Option<String>>(&db, note, &[&3]).await, None);
    }

    /// What a failure prints: this file as the caller, the SQL, and the
    /// server's own message.
    async fn failure<T: Send + 'static>(run: impl Future<Output = T> + Send + 'static) -> String {
        let Err(panicked) = tokio::spawn(run).await else {
            panic!("the statement fails");
        };
        let message = panicked.into_panic();
        message.downcast_ref::<String>().expect("a message").clone()
    }

    #[tokio::test]
    async fn a_failure_names_its_caller_its_sql_and_its_cause() {
        let db = probe_db().await;
        let pool = db.pool().clone();
        let message = failure(async move {
            query_scalar::<i64>(&pool, "SELECT count(*) FROM absent_table", &[]).await
        });
        let message = message.await;
        for part in [
            file!(),
            "SELECT count(*) FROM absent_table",
            "\"absent_table\" does not exist",
        ] {
            assert!(message.contains(part), "{part}: {message}");
        }
        let pool = db.pool().clone();
        let message =
            failure(
                async move { execute_sql(&pool, "INSERT INTO probe VALUES (1), (1)", &[]).await },
            );
        let message = message.await;
        for part in [file!(), "INSERT INTO probe", "probe_pkey"] {
            assert!(message.contains(part), "{part}: {message}");
        }
        let pool = db.pool().clone();
        let message =
            failure(async move { query_scalar::<i64>(&pool, "SELECT id FROM probe", &[]).await });
        let message = message.await;
        assert!(
            message.contains("in: SELECT id FROM probe"),
            "no row: {message}"
        );
        let pool = db.pool().clone();
        let message = failure(async move { query_scalar::<i32>(&pool, "SELECT 1, 2", &[]).await });
        let message = message.await;
        assert!(message.contains("2 columns"), "{message}");
    }
}
