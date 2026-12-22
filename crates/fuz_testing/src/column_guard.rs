//! The column-projection drift assertion shared by the spine's
//! `tests/columns.rs` guards.
//!
//! The overview is on [`assert_column_projections`].

#![expect(
    clippy::expect_used,
    reason = "a test harness: a setup fault panics loudly naming the step, and the in-tests carve-out doesn't reach a library module"
)]

use fuz_db::{ColumnProjections, Pool, column_projection_mismatches_merged, query_ready_columns};

/// Assert that `registries`, merged, describe the live `public` schema of
/// `pool` exactly — every table projected or exempt, every projection const
/// naming exactly its live columns, no stale entry.
///
/// `pool` is the test's `fresh_test_db` database, so "live" means the
/// schema the crate's migration chains just built.
///
/// Each migrating crate ships a `tests/columns.rs` pinning that every live
/// table is either a `*_COLUMNS` projection const naming exactly its columns or
/// a reasoned exemption. What varies between them is only the *registry* — which
/// [`ColumnProjections`] sets that crate's migration chains contribute, plus any
/// fixture-local exemption. The assertion itself (read the live `public` schema,
/// merge the sets, require no mismatches) is identical across them;
/// [`assert_column_projections`] is that body, and each guard keeps its own
/// registry declaration.
///
/// Rust twin of the assertion inside `fuz_app`'s
/// `src/test/db/column_projections.db.test.ts`.
///
/// # Panics
///
/// Panics if the pool is unreachable or the introspection query fails (setup
/// faults), and — the point of the helper — asserts with every mismatch
/// message on one line each when the registry and the schema disagree.
pub async fn assert_column_projections(pool: &Pool, registries: &[ColumnProjections]) {
    let client = pool.get().await.expect("pool.get");
    let live = query_ready_columns(&client, "public")
        .await
        .expect("query_ready_columns");
    let mismatches = column_projection_mismatches_merged(&live, registries);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Every table `registries` name, the exempt ones included, in their order.
///
/// For the domain tables a `_testing_reset` empties
/// ([`crate::truncate_reset_state`]): [`assert_column_projections`] holds the
/// registries to the live tables, so a new table can't be left out of the
/// reset. Pass the server's own domain registries alone, not the list the
/// guard takes: the spine's name the migration tracker and the auth tables,
/// which a reset keeps or clears itself.
#[must_use]
pub fn projection_tables(registries: &[ColumnProjections]) -> Vec<&'static str> {
    registries
        .iter()
        .flat_map(|registry| {
            let projected = registry.projections.iter().map(|(table, _)| *table);
            projected.chain(registry.exempt.iter().copied())
        })
        .collect()
}
