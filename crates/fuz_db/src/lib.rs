//! `fuz_db` — `PostgreSQL` pool wrapper, migration runner, and query helpers.
//!
//! Mirrors `fuz_app`'s TypeScript `db/` subsystem
//! (pool wrapper, advisory-lock identity-tracked migrations, `query_*`
//! helpers over a borrowed client). It connects to a server and has no
//! embedded engine.
//!
//! ## Consumer pattern
//!
//! Consumers (the spine servers and `testing_spine_stub`) build a [`Pool`] via
//! [`create_pool`] at startup and pass `&Client` (or `&Transaction`)
//! to their query functions. No trait abstraction layer — query
//! functions are generic over `&(impl GenericClient + ?Sized)` per
//! `fuz_app`'s `QueryDeps` convention. An action handler holds its request's
//! handle as an [`ActionDb`] (a pooled client or the request's transaction)
//! and runs those generic query functions over it with
//! [`action_db_dispatch!`].
//!
//! ## Testing
//!
//! The integration tests run on an in-process pglet server, or on `PostgreSQL`
//! when `FUZ_TEST_POSTGRES_URL` is set: the crate's `README.md` § Testing.

pub mod action_db;
pub mod column_projections;
pub mod commit_watch;
pub mod error;
pub mod find_page;
pub mod migration;
pub mod migration_schema;
pub mod pg_error;
pub mod pg_param;
pub mod pool;
pub mod prepared;
pub mod schema_ready;
pub mod schema_snapshot;
pub mod sql_helpers;
pub mod sql_identifier;
pub mod status;

pub use action_db::ActionDb;
pub use column_projections::{
    ColumnProjections, DB_COLUMN_PROJECTIONS, column_projection_mismatches,
    column_projection_mismatches_merged, columns_not_in,
};
pub use commit_watch::CommitWatch;
pub use error::{DbError, MigrationError};
pub use migration::{assert_migration_namespaces, baseline, run_migrations};
pub use migration_schema::{
    Migration, MigrationNamespace, MigrationResult, RESERVED_NAMESPACES, migration_checksum,
};
pub use pg_error::{
    PgErrorKind, classify_pg_error, is_db_deadlock_in_chain, is_db_timeout_in_chain,
    is_db_unavailable_in_chain, is_pg_unique_violation, sqlstate_in_chain,
};
pub use pg_param::UntypedTextParam;
pub use pool::{
    DEFAULT_AUDIT_CHECKOUT_TIMEOUT, DEFAULT_CHECKOUT_TIMEOUT, DEFAULT_POOL_MAX_SIZE,
    DEFAULT_SESSION_TIMEOUTS, Pool, PoolClient, PoolOptions, SessionTimeouts, checkout_timeouts,
    commit_checked, create_pool,
};
pub use prepared::query_opt_prepared;
pub use schema_ready::{
    ExpectedSchema, MissingColumns, SchemaDriftResult, check_schema_drift, format_schema_drift,
    merge_expected_schemas, query_ready_columns,
};
pub use schema_snapshot::{
    ColumnSnapshot, ConstraintSnapshot, EnumSnapshot, IndexSnapshot, SchemaSnapshot,
    SequenceSnapshot, TableSnapshot, query_schema_snapshot,
};
pub use sql_helpers::{
    column_index, escape_like_pattern, iso8601_timestamp_column, iso8601_timestamp_expr,
    omit_columns, qualify_columns,
};
pub use sql_identifier::{assert_valid_sql_identifier, is_valid_sql_identifier};
pub use status::{
    ChecksumMismatch, DbStatus, Divergence, MigrationStatus, TableStatus, format_db_status,
    query_db_status,
};

/// Re-export of `tokio_postgres` so consumers don't need to declare the
/// dependency themselves when working with row decoders or its error type.
pub use tokio_postgres;

/// Re-export of `deadpool_postgres`, for its `GenericClient`, which query
/// functions bound on, and for custom pool configurations.
pub use deadpool_postgres;
