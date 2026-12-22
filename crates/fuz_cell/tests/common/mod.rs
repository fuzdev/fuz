//! Shared test setup for `fuz_cell`'s PG-backed integration tests.
//!
//! Each test opens a database of its own through `fuz_testing::fresh_test_db`.

use fuz_auth::AUTH_MIGRATIONS;
use fuz_cell::CELL_MIGRATIONS;
use fuz_testing::{TestDb, TestEngine, TestingDbOptions};

/// This suite's database: the crate's full DDL surface in FK order — auth first (`cell` FKs into
/// `actor`), then cell.
const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_cell",
    migrations: &[AUTH_MIGRATIONS, CELL_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

/// A fresh database with the auth and cell chains, ready for fixture seeding.
pub async fn fresh_db() -> TestDb {
    DB.open().await
}

/// [`fresh_db`] on PostgreSQL alone, for a test of what only PostgreSQL has.
pub async fn fresh_postgres_db() -> TestDb {
    DB.postgres_only().open().await
}
