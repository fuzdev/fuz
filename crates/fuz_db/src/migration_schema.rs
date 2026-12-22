//! Migration data types: [`Migration`], [`MigrationNamespace`],
//! [`MigrationResult`], [`migration_checksum`], the reserved-namespace registry.
//!
//! Identity-tracked: `(namespace, name, sequence, applied_at, checksum)`,
//! matching `fuz_app`'s `db/migrate.ts`. The runner verifies at boot that the
//! applied list is a strict name-prefix of the code's migration array,
//! and that each recorded checksum is the code's — see [`crate::migration::run_migrations`] for the
//! algorithm.

use crate::error::{DbError, MigrationError};

/// Reserved namespace names.
///
/// The spine crates own these, each shipping its namespace through
/// [`MigrationNamespace::spine`] for consumers to splice ahead of their own:
/// `fuz_auth` (auth surface), `fuz_cell` (cell substrate), and `fuz_facts`
/// (fact substrate). [`crate::run_migrations`] refuses a namespace bearing one
/// of these names unless the spine crate built it, so a consumer can't mint a
/// name whose tracker rows collide with a spine chain's.
pub const RESERVED_NAMESPACES: &[&str] = &["fuz_auth", "fuz_cell", "fuz_facts"];

/// The [`RESERVED_NAMESPACES`] whose entries are edited in place
/// ([`MigrationNamespace::editable`]); the rest are append-only.
const EDITABLE_RESERVED_NAMESPACES: &[&str] = &["fuz_cell"];

/// A single migration: a stable `name` + an SQL `sql` body applied via
/// `client.batch_execute` inside the runner's chain transaction.
///
/// `name` is **descriptive identity, not a version ordinal** (`full_cell_schema`,
/// not `cell_v0`): the runner orders by the `sequence` column and matches `name`
/// by position, so a `_vN` suffix would only duplicate `sequence`. It is half
/// the `schema_version` PK, so it must match the TS twin byte-for-byte (the
/// swap-freely invariant), as a spine chain's `sql` does too.
///
/// `sql` holds no transaction control (`BEGIN`, `COMMIT`, `ROLLBACK`): a
/// `COMMIT` or `ROLLBACK` would end the chain's transaction.
///
/// Array index = position in the chain. Whether a chain's entries may
/// change after they ship is its namespace's rule
/// ([`MigrationNamespace::editable`]): `fuz_auth` and `fuz_facts` append only,
/// and `fuz_cell`'s one entry is rewritten in place. See
/// `fuz_app/docs/migrations.md` § Schema stability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    /// Stable identity recorded in the `schema_version` tracker.
    pub name: &'static str,
    /// DDL body applied via `client.batch_execute`. Multiple statements
    /// in one string are supported.
    pub sql: &'static str,
}

/// The checksum the runner records with an applied migration: the BLAKE3 of its
/// raw `sql`, 64 lowercase hex, comments and whitespace included. Twin of the
/// TS `migration_checksum`.
#[must_use]
pub fn migration_checksum(sql: &str) -> String {
    blake3::hash(sql.as_bytes()).to_hex().to_string()
}

/// A named group of ordered migrations.
///
/// Built with [`Self::new`] (a consumer namespace) or [`Self::spine`] (a spine
/// crate's own); the private ownership flag keeps a struct literal from
/// skipping that choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationNamespace {
    /// Namespace key. A [`Self::new`] namespace must not use a
    /// [`RESERVED_NAMESPACES`] name — [`crate::migration::run_migrations`]
    /// refuses it before touching the database.
    pub name: &'static str,
    /// Migrations in execution order. Array index = position in the chain.
    pub migrations: &'static [Migration],
    /// Whether an entry may be edited in place after a database has run it
    /// ([`Self::editable`]). The edit doesn't reach that database, so its boot
    /// logs a warning for each edited entry instead of refusing. `false`, the
    /// default, is an append-only namespace.
    pub editable: bool,
    /// Set by [`Self::spine`] only: the namespace is a spine crate's own.
    spine_owned: bool,
}

impl MigrationNamespace {
    /// Construct a consumer `MigrationNamespace` (`const`-friendly). Its name
    /// must not be one of [`RESERVED_NAMESPACES`].
    #[must_use]
    pub const fn new(name: &'static str, migrations: &'static [Migration]) -> Self {
        Self {
            name,
            migrations,
            editable: false,
            spine_owned: false,
        }
    }

    /// Construct a spine crate's own namespace — the one form the runner
    /// admits under a [`RESERVED_NAMESPACES`] name, and it must use one. For
    /// `fuz_auth`, `fuz_cell`, and `fuz_fact` (and their tests that run a
    /// prefix of the chain); consumer code uses [`Self::new`].
    #[must_use]
    pub const fn spine(name: &'static str, migrations: &'static [Migration]) -> Self {
        Self {
            name,
            migrations,
            editable: false,
            spine_owned: true,
        }
    }

    /// Declare that the namespace's entries may be edited in place after a
    /// database has run them, so an edited one warns at boot instead of refusing.
    /// For a consumer's own namespace: a spine namespace's mode is fixed, and
    /// [`crate::run_migrations`] refuses one whose mode was changed.
    #[must_use]
    pub const fn editable(mut self) -> Self {
        self.editable = true;
        self
    }
}

/// Result of running migrations for a single namespace.
///
/// Already-up-to-date namespaces are **omitted** from the runner's
/// return value rather than carrying an empty `applied_names` entry.
#[derive(Debug, Clone)]
pub struct MigrationResult {
    /// Echoes [`MigrationNamespace::name`].
    pub namespace: &'static str,
    /// Migration names applied in this run, sequence-ascending.
    pub applied_names: Vec<String>,
}

/// Check that `ns` names a reserved namespace exactly when a spine crate built
/// it ([`MigrationNamespace::spine`]), and that a spine namespace is in its own
/// mode ([`EDITABLE_RESERVED_NAMESPACES`]).
///
/// Used by the runner before it touches the database.
///
/// # Errors
///
/// Returns [`MigrationError::NamespaceReserved`] for a consumer namespace
/// bearing a reserved name, [`MigrationError::NamespaceNotReserved`] for a
/// spine-built namespace bearing an unreserved one, or
/// [`MigrationError::NamespaceModeChanged`] for a spine namespace in the other
/// mode.
pub(crate) fn assert_namespace_ownership(ns: &MigrationNamespace) -> Result<(), DbError> {
    let name = ns.name;
    match (RESERVED_NAMESPACES.contains(&name), ns.spine_owned) {
        (true, false) => Err(MigrationError::NamespaceReserved {
            namespace: name.to_owned(),
        }
        .into()),
        (false, true) => Err(MigrationError::NamespaceNotReserved {
            namespace: name.to_owned(),
        }
        .into()),
        (true, true) => {
            let editable = EDITABLE_RESERVED_NAMESPACES.contains(&name);
            if ns.editable == editable {
                Ok(())
            } else {
                Err(MigrationError::NamespaceModeChanged {
                    namespace: name.to_owned(),
                    editable,
                }
                .into())
            }
        }
        (false, false) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::migration_checksum;

    /// The same vectors pin the TS twin (`fuz_app`'s `migrate.db.test.ts`).
    #[test]
    fn migration_checksum_is_the_blake3_of_the_raw_text() {
        assert_eq!(
            migration_checksum(""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_ne!(
            migration_checksum("SELECT 1"),
            migration_checksum("SELECT 1\n")
        );
    }
}
