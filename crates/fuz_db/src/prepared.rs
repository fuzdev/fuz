//! Statements prepared once a connection.
//!
//! [`query_opt_prepared`] runs a fixed statement through deadpool's
//! per-connection statement cache (`GenericClient::prepare_cached`), so each
//! pooled connection parses it once, PostgreSQL can reuse its plan, and every
//! later call skips the prepare round trip an unnamed statement pays. For a
//! statement whose parse and plan cost more than its execution, as the cell
//! gate's one read does.
//! Twin of TS `prepared_sql` (`db/db.ts`).
//!
//! The cache is per connection and never evicts, so only a fixed text belongs
//! in it: the `&'static str` bound admits a literal or a built-once
//! `LazyLock` text's `as_str()`, and refuses a `format!` result built per call.
//! A transaction shares its connection's cache. [`create_pool`] keeps
//! deadpool's default recycling (`Fast`), which holds the cache across
//! checkouts.
//!
//! A statement stays prepared through a schema change on its connection:
//! PostgreSQL re-plans it, and refuses it (`0A000`, "cached plan must not
//! change result type") once a column it returns changes type, a type
//! dropped and recreated included (a `DROP SCHEMA` and re-migration); the
//! refusal holds on that connection until it closes, since the cache keeps
//! the statement. So does the `26000` a `DISCARD ALL` or `DEALLOCATE` on the
//! connection causes. A server migrates before it serves; a test that
//! recreates the schema under a pool that already ran the statement opens a
//! fresh pool.
//!
//! [`create_pool`]: crate::create_pool

use deadpool_postgres::GenericClient;
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;

/// Run a fixed statement, prepared once on the connection (module doc), and
/// return its first row, or `None` for no rows.
///
/// `client.query_opt` over the cached statement: more than one row is the
/// driver's error, as there.
///
/// # Errors
///
/// The driver's error, from the prepare or the query.
pub async fn query_opt_prepared<C: GenericClient + ?Sized>(
    client: &C,
    sql: &'static str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<Option<Row>, tokio_postgres::Error> {
    let statement = client.prepare_cached(sql).await?;
    client.query_opt(&statement, params).await
}
