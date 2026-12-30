//! Cell subsystem migration namespace.
//!
//! Ships [`CELL_MIGRATIONS`] (`"fuz_cell"`) — the `cell` content primitive +
//! `cell_grant` / `cell_field` / `cell_item` siblings — which consumers
//! splice into [`fuz_db::run_migrations`] after [`fuz_auth::AUTH_MIGRATIONS`]
//! (`cell_grant` FKs into `actor`, so `AUTH_MIGRATIONS` must precede it in the
//! runner's namespace slice).
//!
//! Migration names are descriptive (`full_cell_schema`) — identity, not an
//! ordinal; the `schema_version.sequence` column carries order. The
//! namespace, its one name and its SQL text are `fuz_app`'s byte for byte
//! (`db/cell_migrations.ts`), so the two spines record identical tracker rows and a DB
//! bootstrapped by one boots clean on the other; the text is held to the hash
//! both repos keep (`fuz_testing::assert_migration_sql_hashes`). The one
//! body is rewritten in place, on both sides at once, when its shape changes,
//! so the namespace is declared [`MigrationNamespace::editable`] and a database
//! that ran an earlier text warns at boot. One that must keep its data is
//! brought to the new body by hand, and others re-bootstrap.

use fuz_db::{Migration, MigrationNamespace};

/// Reserved namespace name — matches [`fuz_db::RESERVED_NAMESPACES`].
///
/// Consumers splice [`CELL_MIGRATIONS`] ahead of their own namespaces and
/// must not reuse this name (`fuz_db::run_migrations` refuses a consumer
/// namespace bearing it).
pub const CELL_MIGRATIONS_NAMESPACE: &str = "fuz_cell";

/// The `cell` content primitive and its `cell_grant` / `cell_field` /
/// `cell_item` sibling tables.
///
/// - `cell.path` is the sole namespace axis, globally unique on active rows, so
///   a soft-deleted cell's path is free again.
/// - `cell.revision` counts the content writes applied to the cell.
///   `cell.updated_at` and `cell.updated_by` are the last one's time and actor.
/// - `idx_cell_root` serves a subtree's feed by its governing root, and
///   `idx_cell_parent` a container's children in creation order.
/// - `idx_cell_refs` covers deleted cells too, whose `refs` the orphan fact
///   queries count.
/// - `cell.created_by` is the owner the edit and manage predicates read, NULL
///   only on a cell created without one. It, `cell.updated_by` and
///   `cell_grant.granted_by` have no foreign key, as `fuz_auth`'s provenance
///   stamps have none: they keep the id they were written with after a purge,
///   and neither a purge's cascade nor a write naming the actor waits on the
///   other. A cell whose owner was purged is managed by a global admin alone,
///   and its `editor` grants still edit it.
/// - `cell_field.name` and `cell_item.position` (a fractional index) are
///   `COLLATE "C"`, where a database's locale (`en_US.UTF-8`) sorts `a` before
///   `B`, so each primary key serves its forward find's order.
const FULL_CELL_SCHEMA: &str = include_str!("migrations/full_cell_schema.sql");

/// Flat ordered migration list. Editable: `full_cell_schema` is rewritten
/// in place (see the module doc).
const MIGRATIONS: &[Migration] = &[Migration {
    name: "full_cell_schema",
    sql: FULL_CELL_SCHEMA,
}];

/// Cell migration namespace ready to splice into the runner. Editable: a
/// database that ran an earlier text of the body warns at boot.
///
/// ```ignore
/// use fuz_cell::CELL_MIGRATIONS;
/// use fuz_auth::AUTH_MIGRATIONS;
/// use fuz_db::run_migrations;
///
/// // FK order: auth (creates `actor`) → cell.
/// run_migrations(&pool, &[AUTH_MIGRATIONS, CELL_MIGRATIONS]).await?;
/// ```
pub const CELL_MIGRATIONS: MigrationNamespace =
    MigrationNamespace::spine(CELL_MIGRATIONS_NAMESPACE, MIGRATIONS).editable();

/// The cell chain's columns registry.
///
/// The tables [`CELL_MIGRATIONS`] creates, each mapped to its
/// `*_COLUMNS` const. Composed by `tests/columns.rs` registries via
/// `fuz_db::column_projection_mismatches_merged`.
pub const CELL_COLUMN_PROJECTIONS: fuz_db::ColumnProjections = fuz_db::ColumnProjections {
    projections: &[
        ("cell", &crate::cell_queries::CELL_COLUMNS),
        ("cell_grant", &crate::cell_grant_queries::CELL_GRANT_COLUMNS),
        ("cell_field", &crate::cell_field_queries::CELL_FIELD_COLUMNS),
        ("cell_item", &crate::cell_item_queries::CELL_ITEM_COLUMNS),
    ],
    exempt: &[],
};

/// Every table [`CELL_MIGRATIONS`] creates, children first.
///
/// What a `testing_*` server's `_testing_reset` splices ahead of its own
/// tables (`fuz_testing::truncate_reset_state`), so a table the chain adds is
/// emptied between tests everywhere. Twin of `fuz_app`'s `CELL_DROP_TABLES` (`db/cell_migrations.ts`).
pub const CELL_DROP_TABLES: &[&str] = &["cell_field", "cell_item", "cell_grant", "cell"];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The const names exactly the tables the chain's DDL leaves behind, and
    /// the tables of the columns registry (held to the live schema by
    /// `tests/columns.rs`).
    #[test]
    fn the_drop_tables_cover_every_table_the_chain_creates() {
        let consts: BTreeSet<String> = CELL_DROP_TABLES.iter().map(|t| (*t).to_owned()).collect();
        assert_eq!(consts.len(), CELL_DROP_TABLES.len(), "a table listed twice");
        assert_eq!(
            consts,
            fuz_testing::migration_created_tables(&CELL_MIGRATIONS),
            "CELL_DROP_TABLES vs the DDL"
        );
        let registry: BTreeSet<String> = CELL_COLUMN_PROJECTIONS
            .projections
            .iter()
            .map(|(table, _)| *table)
            .chain(CELL_COLUMN_PROJECTIONS.exempt.iter().copied())
            .map(str::to_owned)
            .collect();
        assert_eq!(
            consts, registry,
            "CELL_DROP_TABLES vs CELL_COLUMN_PROJECTIONS"
        );
    }

    #[test]
    fn the_sql_is_the_text_both_spines_run() {
        fuz_testing::assert_migration_sql_hashes(&CELL_MIGRATIONS);
    }

    /// As the TS namespace is declared.
    #[test]
    fn the_namespace_is_editable() {
        const { assert!(CELL_MIGRATIONS.editable) }
    }
}
