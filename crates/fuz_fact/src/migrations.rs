//! Fact + memo + possession migration namespace.
//!
//! The namespace is `fuz_facts` (the TS `FACT_MIGRATION_NAMESPACE`), one of
//! [`fuz_db::RESERVED_NAMESPACES`]. A consumer splices [`FACT_MIGRATIONS`]
//! itself into [`fuz_db::run_migrations`], **after `fuz_auth`**:
//! `fact_holder.actor_id` references the auth schema's `actor` table (an SQL
//! edge only; the crate still depends on no auth code).
//!
//! **The released chain is frozen — every schema change ships as an appended
//! migration.** An applied entry never reruns, so an edit to a released one
//! never reaches a database that already recorded it, and that database's next
//! boot refuses on the checksum it recorded (`checksum-mismatch`).
//! Never edit, rename, reorder, or re-purpose an entry in `MIGRATIONS`; add
//! each change as a new appended `Migration` with idempotent DDL, so a fresh
//! bootstrap and a deployed database converge on the same shape. Every entry
//! is twinned with `fuz_app`'s fact migrations at the same position, its name
//! and its SQL text byte for byte (the `_testing_migration_tracker` parity gate
//! compares the recorded rows, and `fuz_testing::assert_migration_sql_hashes`
//! holds the texts to the hashes both repos keep).

use fuz_db::{Migration, MigrationNamespace};

/// Namespace key for the fact + memo tables. Matches the canonical TS
/// `FACT_MIGRATION_NAMESPACE`.
pub const FACT_MIGRATIONS_NAMESPACE: &str = "fuz_facts";

/// `fact`, `fact_ref` and `memo`. Frozen — see the module doc.
///
/// `fact.hash` is the `blake3:<hex64>` content address, its bytes embedded or
/// at an external URL: the `CHECK` requires at least one, and the store writes
/// exactly one. `fact_ref.target_hash` has no foreign key, since a reference may
/// name a fact stored on another instance. No store reads or writes `memo` yet.
const FULL_FACT_SCHEMA: &str = include_str!("migrations/full_fact_schema.sql");

/// `fact_holder` — which actors hold which facts, the possession record cell
/// ref admission reads: one row per actor and fact the actor has put, a
/// deduplicated put by a second actor included.
///
/// Both foreign keys cascade: deleting an actor erases its possession, and
/// deleting a fact (the orphan sweep) drops its holders. The primary key leads
/// with `actor_id`, serving the admission lookup and the actor-side cascade;
/// `idx_fact_holder_hash` serves the fact-side one. `created_at` is the
/// holder's most recent put, not the first.
const FACT_HOLDER: &str = include_str!("migrations/fact_holder.sql");

/// Flat ordered migration list. **Frozen + append-only** — see the module doc.
const MIGRATIONS: &[Migration] = &[
    Migration {
        name: "full_fact_schema",
        sql: FULL_FACT_SCHEMA,
    },
    Migration {
        name: "fact_holder",
        sql: FACT_HOLDER,
    },
];

/// The fact migration namespace. Consumers splice this into
/// [`fuz_db::run_migrations`] — e.g.
/// `run_migrations(&pool, &[fuz_auth::AUTH_MIGRATIONS, fuz_cell::CELL_MIGRATIONS, fuz_fact::FACT_MIGRATIONS])`.
pub const FACT_MIGRATIONS: MigrationNamespace =
    MigrationNamespace::spine(FACT_MIGRATIONS_NAMESPACE, MIGRATIONS);

/// The fact chain's columns registry.
///
/// `fact` and `fact_holder` map to their `*_COLUMNS` consts; `fact_ref` (the
/// edge table, read as `target_hash` lists, never as rows) and `memo`
/// (reserved for `MemoStore` — no reads yet) are exempt. Composed by
/// `tests/columns.rs` registries via
/// `fuz_db::column_projection_mismatches_merged`.
pub const FACT_COLUMN_PROJECTIONS: fuz_db::ColumnProjections = fuz_db::ColumnProjections {
    projections: &[
        ("fact", &crate::fact_queries::FACT_COLUMNS),
        (
            "fact_holder",
            &crate::fact_holder_queries::FACT_HOLDER_COLUMNS,
        ),
    ],
    exempt: &["fact_ref", "memo"],
};

/// Every table [`FACT_MIGRATIONS`] creates, children first.
///
/// What a `testing_*` server's `_testing_reset` splices ahead of its own
/// tables (`fuz_testing::truncate_reset_state`), so a table the chain adds is
/// emptied between tests everywhere. Twin of `fuz_app`'s `FACT_DROP_TABLES` (`db/fact_migrations.ts`).
pub const FACT_DROP_TABLES: &[&str] = &["fact_holder", "memo", "fact_ref", "fact"];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The const names exactly the tables the chain's DDL leaves behind, and
    /// the tables of the columns registry (held to the live schema by
    /// `tests/columns.rs`).
    #[test]
    fn the_drop_tables_cover_every_table_the_chain_creates() {
        let consts: BTreeSet<String> = FACT_DROP_TABLES.iter().map(|t| (*t).to_owned()).collect();
        assert_eq!(consts.len(), FACT_DROP_TABLES.len(), "a table listed twice");
        assert_eq!(
            consts,
            fuz_testing::migration_created_tables(&FACT_MIGRATIONS),
            "FACT_DROP_TABLES vs the DDL"
        );
        let registry: BTreeSet<String> = FACT_COLUMN_PROJECTIONS
            .projections
            .iter()
            .map(|(table, _)| *table)
            .chain(FACT_COLUMN_PROJECTIONS.exempt.iter().copied())
            .map(str::to_owned)
            .collect();
        assert_eq!(
            consts, registry,
            "FACT_DROP_TABLES vs FACT_COLUMN_PROJECTIONS"
        );
        let reserved: BTreeSet<String> = crate::FACT_STORE_TABLES
            .iter()
            .map(|t| (*t).to_owned())
            .collect();
        assert_eq!(
            consts, reserved,
            "FACT_DROP_TABLES vs FACT_STORE_TABLES, the tables a reference may not name"
        );
    }

    #[test]
    fn the_sql_is_the_text_both_spines_run() {
        fuz_testing::assert_migration_sql_hashes(&FACT_MIGRATIONS);
    }

    /// As the TS namespace is declared.
    #[test]
    fn the_namespace_is_append_only() {
        const { assert!(!FACT_MIGRATIONS.editable) }
    }
}
