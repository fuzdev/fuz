//! Predicates over a database error's SQLSTATE, and the code itself for logs.
//!
//! One predicate per class a caller acts on; a class with a single reader is
//! matched there on `tokio_postgres::Error::code()`. Twin of `fuz_app`'s
//! `db/pg_error.ts`.

use tokio_postgres::error::SqlState;

/// Return `true` if the error is a unique constraint violation
/// (SQLSTATE 23505).
#[must_use]
pub fn is_pg_unique_violation(error: &tokio_postgres::Error) -> bool {
    error.code() == Some(&SqlState::UNIQUE_VIOLATION)
}

/// Whether the error is a refusal by a foreign key, such as deleting a row
/// others reference.
///
/// SQLSTATE 23503 (`foreign_key_violation`) or 23001 (`restrict_violation`).
/// Both are matched because which one an `ON DELETE RESTRICT` raises depends on
/// the server: 23001 from `PostgreSQL` 18 on, 23503 before. Twin of the TS
/// `is_pg_foreign_key_violation`.
#[must_use]
pub fn is_pg_foreign_key_violation(error: &tokio_postgres::Error) -> bool {
    matches!(
        error.code(),
        Some(&SqlState::FOREIGN_KEY_VIOLATION | &SqlState::RESTRICT_VIOLATION)
    )
}

/// The SQLSTATE code of the first driver error in `error`'s chain that has one.
///
/// The chain is `error` itself, then each `source()`. A link is the driver's
/// `tokio_postgres::Error` or the `tokio_postgres::error::DbError` beneath it,
/// which is all a `#[error(transparent)]` wrapper leaves: its `source()` skips
/// the error it wraps. `None` when no link carries a code (a connection,
/// timeout, or decode failure, or no driver error). A [`crate::DbError::Migration`] is not a link: its
/// driver error is reached by matching the variant.
///
/// For logs: a `tokio_postgres::Error`'s `Display` and the chain's rendered
/// text omit the code, and a wrapper (`DbError`, a pool error, a store error)
/// hides the driver error behind `source()`.
#[must_use]
pub fn sqlstate_in_chain<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a str> {
    std::iter::successors(Some(error), |link| link.source())
        .find_map(|link| {
            link.downcast_ref::<tokio_postgres::Error>()
                .and_then(tokio_postgres::Error::code)
                .or_else(|| {
                    link.downcast_ref::<tokio_postgres::error::DbError>()
                        .map(tokio_postgres::error::DbError::code)
                })
        })
        .map(SqlState::code)
}

/// Whether `error`'s chain holds a statement Postgres ended for taking too long.
///
/// `57014` (`statement_timeout`, or a cancel) or `55P03` (`lock_timeout`, or a
/// `NOWAIT` refusal). A request surface answers it as the database unavailable,
/// like a failed checkout. Twin of the TS `is_pg_timeout`. The chain is
/// [`sqlstate_in_chain`]'s.
#[must_use]
pub fn is_db_timeout_in_chain(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(sqlstate_in_chain(error), Some("57014" | "55P03"))
}

/// Whether `error`'s chain holds a transaction Postgres ended to break a
/// deadlock (`40P01`).
///
/// A request surface answers it as the database unavailable — retryable, and
/// no fault of the request — with no retry in the server. Twin of the TS
/// `is_pg_deadlock`. The chain is [`sqlstate_in_chain`]'s.
#[must_use]
pub fn is_db_deadlock_in_chain(error: &(dyn std::error::Error + 'static)) -> bool {
    sqlstate_in_chain(error) == Some("40P01")
}

/// Whether `error`'s chain says the database was unavailable to its caller.
///
/// A failed pool checkout, a timed-out statement ([`is_db_timeout_in_chain`]),
/// or a deadlock's victim ([`is_db_deadlock_in_chain`]). Twin of the TS
/// `is_db_unavailable_error`.
#[must_use]
pub fn is_db_unavailable_in_chain(error: &(dyn std::error::Error + 'static)) -> bool {
    is_db_timeout_in_chain(error)
        || is_db_deadlock_in_chain(error)
        || std::iter::successors(Some(error), |link| link.source())
            .any(<dyn std::error::Error>::is::<deadpool_postgres::PoolError>)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("wrapper")]
    struct Wrapper(#[source] std::io::Error);

    /// A chain with no driver error has no SQLSTATE. The `Some` path needs a
    /// server-raised `tokio_postgres::Error`, which only the driver can build
    /// — the Postgres-backed `pg_error_classification_unique_violation`
    /// integration test covers it.
    #[test]
    fn sqlstate_in_chain_is_none_without_a_driver_error() {
        let error = Wrapper(std::io::Error::other("connection reset"));
        assert_eq!(sqlstate_in_chain(&error), None);
    }
}
