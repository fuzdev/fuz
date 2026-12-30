//! Auth subsystem migration namespace.
//!
//! Ships the reserved `"fuz_auth"` namespace ([`AUTH_MIGRATIONS_NAMESPACE`]),
//! built with [`fuz_db::MigrationNamespace::spine`] so the
//! [`fuz_db::run_migrations`] runner admits it under the reserved name.
//! Consumers splice their own namespaces after it; the runner refuses one
//! bearing a reserved name.
//!
//! A single namespace with one flat migration list, matching the TS
//! shape (one `"fuz_auth"` namespace, flat array).
//!
//! **The released chain is frozen — every schema change ships as an
//! appended migration.** Once a consumer holds a long-lived production
//! database, an already-bootstrapped DB has recorded the existing
//! migrations as applied, so an edit to a released migration's SQL never
//! runs there: the `CREATE TABLE IF NOT EXISTS` doesn't re-run and the new
//! column never lands. Where the database recorded the entry's checksum, its
//! next boot refuses (`checksum-mismatch`); on a row without one the runner
//! can't tell, and auth breaks silently. (The `deleted_at` / `deleted_by` soft-delete columns
//! were baked into `full_auth_schema.sql` this way; an older deployed DB
//! never got them and every login broke.) So never edit, rename, reorder,
//! or re-purpose an entry in `MIGRATIONS`: add every additive change as a
//! NEW appended `Migration` (its own `.sql` file) using idempotent
//! `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, so a fresh bootstrap and an
//! old deployed DB converge on the same shape. The `/ready` schema-drift
//! probe is the runtime net (fails the deploy loud on a missing column);
//! discipline prevents the drift, the probe catches a lapse before cutover.
//! Dev/test DBs (no long-lived data) may still drop + re-bootstrap freely.
//!
//! **Every entry is twinned with `fuz_app`'s `AUTH_MIGRATIONS` at the same
//! position**, its name and its SQL text byte for byte: one text runs on both
//! spines, and the `_testing_migration_tracker` parity gate compares the
//! `(namespace, name, sequence, checksum)` rows both record, so a consumer can point
//! either implementation at one database. The `.sql` files are copies of
//! `fuz_app`'s, held to the hashes both repos keep
//! (`fuz_testing::assert_migration_sql_hashes`). Append on both sides in the
//! same change, so no entry below repeats the rule. The files hold only the
//! comments their statements need; why an entry exists is documented here.

use fuz_db::{Migration, MigrationNamespace};

/// Reserved namespace name — matches [`fuz_db::RESERVED_NAMESPACES`].
pub const AUTH_MIGRATIONS_NAMESPACE: &str = "fuz_auth";

/// The base schema: `account`, `actor`, `role_grant`, `auth_session`,
/// `bootstrap_lock`, `app_settings`, `api_token`, `invite` and `audit_log`,
/// with their indexes and the two single-row seeds. Later entries change some
/// of it, so a column, index or foreign key here may be gone by the end of the
/// chain.
///
/// - `account.deleted_at` / `actor.deleted_at` are the soft-delete tombstone
///   (delete = soft, purge = hard), which auth resolution treats as absent. The
///   username and email unique indexes stay unconditional, so a soft-deleted
///   identity stays reserved.
/// - `idx_actor_name_lower` serves `actor_search`'s case-insensitive prefix
///   match (`LOWER(name) LIKE LOWER(query) || '%'`), which without
///   `text_pattern_ops` falls back to a sequential scan.
/// - `audit_log`'s four identity columns carry no foreign key: the log is an
///   append-only record, and `ON DELETE SET NULL` erased the attribution it
///   exists to keep. The ids resolve by JOIN while the rows stay, and a purge's
///   own audit event snapshots the identity into its metadata.
///
/// The tracker runs the body once per database, so it is **frozen** despite
/// its `IF NOT EXISTS`es: see the module doc.
const FULL_AUTH_SCHEMA: &str = include_str!("migrations/full_auth_schema.sql");

/// Consentful role grants: the `role_grant_offer` table, and `scope_kind` /
/// `scope_id` / `source_offer_id` / `revoked_reason` on `role_grant`, whose
/// `(actor_id, role)` partial unique index gives way to a scope-aware one.
///
/// - The `(scope_kind, scope_id)` pair is both null (global) or both non-null
///   (scoped). The partial unique indexes read a null scope as
///   [`crate::ROLE_GRANT_OFFER_SCOPE_KIND_GLOBAL_TOKEN`] and
///   [`crate::ROLE_GRANT_OFFER_SCOPE_SENTINEL_UUID`], so two global rows
///   collide.
/// - `role_grant_scope_kind_paired` is added in a `DO` block whose handler
///   swallows `duplicate_object` in a subtransaction: a duplicate caught in the
///   host language would already have aborted the chain's transaction.
///   PostgreSQL, `PGlite` and pglet all run that form.
const ROLE_GRANT_OFFER_AND_SCOPED_ROLE_GRANTS: &str =
    include_str!("migrations/role_grant_offer_and_scoped_role_grants.sql");

/// Per-credential token scoping: `api_token.scope JSONB NOT NULL`.
///
/// 1. The column is added nullable, so the `ALTER` is instant on a populated
///    table.
/// 2. Every token already there is backfilled as full authority, flagged
///    `grandfathered`: it keeps working, and stays distinguishable from a
///    deliberately minted full token, so the token find can label it and an
///    operator can count what needs re-minting.
/// 3. `SET NOT NULL` makes "unscoped" unrepresentable from here on.
///
/// `TokenScopeDocument::parse` is fail-closed, so a drift between the
/// backfilled literal and the parser would stop every such token; the migration
/// suite parses the literal back.
const API_TOKEN_SCOPE: &str = include_str!("migrations/api_token_scope.sql");

/// `UNIQUE` index on `api_token(token_hash)`, the column every bearer request
/// looks up, which `full_auth_schema` leaves unindexed.
///
/// `UNIQUE` because both spines resolve a token with an at-most-one read: two
/// rows sharing a hash would let the two disagree about which credential
/// answered. If it ever fails on a live database, find out why two rows
/// collided rather than relax the index.
const API_TOKEN_HASH_UNIQUE_INDEX: &str =
    include_str!("migrations/api_token_hash_unique_index.sql");

/// GIN on `audit_log.metadata`, which the per-cell audit timeline's
/// `metadata @>` containment queries (`fuz_cell`'s
/// `query_audit_log_find_by_cell`) read.
///
/// `jsonb_path_ops` serves exactly `@>`, with a smaller, faster index than the
/// default `jsonb_ops`. pglet parses the operator class and ignores it, serving
/// `@>` from its generic GIN.
const AUDIT_LOG_METADATA_GIN_INDEX: &str =
    include_str!("migrations/audit_log_metadata_gin_index.sql");

/// Drops `auth_session.last_seen_at`. A session's lifetime is a hard cap set at
/// mint and nothing updated the column after it, so it always equaled
/// `created_at`.
const DROP_SESSION_LAST_SEEN_AT: &str = include_str!("migrations/drop_session_last_seen_at.sql");

/// `role_grant_offer.expire_audited_at`, the claim stamp that keeps an offer
/// expiry from being audited twice, and the partial index serving the sweep's
/// claim.
///
/// An expired pending offer has no terminal state (expiry is computed from
/// `expires_at`, never written), so the sweep claims rows by setting the stamp
/// in the transaction of their `role_grant_offer_expire` audit rows. It is no
/// lifecycle state: the column stays out of the
/// `role_grant_offer_single_terminal` check, the pending predicate and the
/// wire, and a re-offer of a stamped row clears it. There is no backfill, so an
/// offer that expired before this migration is audited on the first sweep after
/// it.
const ROLE_GRANT_OFFER_EXPIRE_AUDITED_AT: &str =
    include_str!("migrations/role_grant_offer_expire_audited_at.sql");

/// `CHECK (username = lower(username))` on `account`: every stored username is
/// lowercase, as the creation paths canonicalize it, so the case-insensitive
/// unique index reads the same value as the column.
///
/// `ADD CONSTRAINT` validates the rows already there: a database holding a
/// mixed-case username, written outside the creation paths, fails with
/// `check_violation` and the chain rolls back. Lowercase those rows
/// (`UPDATE account SET username = lower(username)`, which the unique index on
/// `LOWER(username)` keeps from colliding) and migrate again.
const ACCOUNT_USERNAME_LOWERCASE: &str = include_str!("migrations/account_username_lowercase.sql");

/// Drops the foreign keys of the provenance stamps — `actor.updated_by` /
/// `deleted_by`, `role_grant.granted_by` / `revoked_by` / `source_offer_id`.
///
/// A stamp keeps the id it was written with after its actor or offer is purged,
/// as `audit_log`'s identity columns do. With the foreign key, a purge's
/// cascade wrote other accounts' rows (`ON DELETE SET NULL`) in whatever order
/// its plan walked them, while a write stamping the purged actor waited on its
/// row holding the one the cascade needed next: a deadlock.
const DROP_PROVENANCE_STAMP_FOREIGN_KEYS: &str =
    include_str!("migrations/drop_provenance_stamp_foreign_keys.sql");

/// `(outcome, created_at)` btree on `audit_log`, which the auth cleanup's
/// retention sweep (`query_audit_log_delete_expired`) selects its batches
/// through.
///
/// A plain `CREATE INDEX` holds a `SHARE` lock on `audit_log` until the chain
/// commits, blocking every audit insert, logins included, while it builds. For
/// a large log or a live shared database, build it out of band first, confirm
/// its `pg_index.indisvalid`, and the migration finds it and does nothing:
///
/// ```sql
/// CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_audit_log_outcome_created_at
///   ON audit_log (outcome, created_at);
/// ```
const AUDIT_LOG_RETENTION_INDEX: &str = include_str!("migrations/audit_log_retention_index.sql");

/// Drops the foreign keys of three more columns that record who or what:
/// `invite.created_by` / `claimed_by` and
/// `role_grant_offer.resulting_role_grant_id`.
///
/// They keep their id once it names nobody, for the reasons on
/// [`DROP_PROVENANCE_STAMP_FOREIGN_KEYS`]. The offer's key also refused a delete
/// of an accepted offer's grant alone, since `ON DELETE SET NULL` broke
/// `role_grant_offer_role_grant_iff_accepted`.
const DROP_INVITE_AND_OFFER_STAMP_FOREIGN_KEYS: &str =
    include_str!("migrations/drop_invite_and_offer_stamp_foreign_keys.sql");

/// Flat ordered migration list. **Frozen + append-only** — entries here are
/// never edited, renamed, or reordered; every schema change is a new appended
/// `Migration`. See the module doc for the silent-outage rationale.
const MIGRATIONS: &[Migration] = &[
    Migration {
        name: "full_auth_schema",
        sql: FULL_AUTH_SCHEMA,
    },
    Migration {
        name: "role_grant_offer_and_scoped_role_grants",
        sql: ROLE_GRANT_OFFER_AND_SCOPED_ROLE_GRANTS,
    },
    Migration {
        name: "api_token_scope",
        sql: API_TOKEN_SCOPE,
    },
    Migration {
        name: "api_token_hash_unique_index",
        sql: API_TOKEN_HASH_UNIQUE_INDEX,
    },
    Migration {
        name: "audit_log_metadata_gin_index",
        sql: AUDIT_LOG_METADATA_GIN_INDEX,
    },
    Migration {
        name: "drop_session_last_seen_at",
        sql: DROP_SESSION_LAST_SEEN_AT,
    },
    Migration {
        name: "role_grant_offer_expire_audited_at",
        sql: ROLE_GRANT_OFFER_EXPIRE_AUDITED_AT,
    },
    Migration {
        name: "account_username_lowercase",
        sql: ACCOUNT_USERNAME_LOWERCASE,
    },
    Migration {
        name: "drop_provenance_stamp_foreign_keys",
        sql: DROP_PROVENANCE_STAMP_FOREIGN_KEYS,
    },
    Migration {
        name: "audit_log_retention_index",
        sql: AUDIT_LOG_RETENTION_INDEX,
    },
    Migration {
        name: "drop_invite_and_offer_stamp_foreign_keys",
        sql: DROP_INVITE_AND_OFFER_STAMP_FOREIGN_KEYS,
    },
];

/// Auth migration namespace ready to splice into the runner.
///
/// ```ignore
/// use fuz_auth::AUTH_MIGRATIONS;
/// use fuz_db::run_migrations;
///
/// // ... after acquiring `Pool`:
/// run_migrations(&pool, &[AUTH_MIGRATIONS, consumer_namespace]).await?;
/// ```
pub const AUTH_MIGRATIONS: MigrationNamespace =
    MigrationNamespace::spine(AUTH_MIGRATIONS_NAMESPACE, MIGRATIONS);

/// The auth chain's columns registry.
///
/// Every table [`AUTH_MIGRATIONS`] creates, mapped to the `*_COLUMNS`
/// const its reads project — plus `bootstrap_lock`, exempt (the single-row
/// lock, read as the `bootstrapped` flag and flipped by conditional
/// UPDATE).
///
/// Composed with the other chains' sets — `fuz_db`'s
/// `DB_COLUMN_PROJECTIONS`, `fuz_cell`'s, `fuz_fact`'s, a consumer's own —
/// by each `tests/columns.rs` via
/// `fuz_db::column_projection_mismatches_merged`, so an auth table added
/// here reaches every downstream registry without per-repo edits.
pub const AUTH_COLUMN_PROJECTIONS: fuz_db::ColumnProjections = fuz_db::ColumnProjections {
    projections: &[
        ("account", &crate::account_queries::ACCOUNT_COLUMNS),
        ("actor", &crate::actor_queries::ACTOR_COLUMNS),
        ("role_grant", &crate::actor_queries::ROLE_GRANT_COLUMNS),
        (
            "role_grant_offer",
            &crate::role_grant_offer_queries::ROLE_GRANT_OFFER_COLUMNS,
        ),
        (
            "auth_session",
            &crate::session_queries::AUTH_SESSION_COLUMNS,
        ),
        ("invite", &crate::invite_queries::INVITE_COLUMNS),
        ("api_token", &crate::api_token_queries::API_TOKEN_COLUMNS),
        ("audit_log", &crate::audit_log_queries::AUDIT_LOG_COLUMNS),
        (
            "app_settings",
            &crate::app_settings_queries::APP_SETTINGS_COLUMNS,
        ),
    ],
    exempt: &["bootstrap_lock"],
};

/// The auth tables `_testing_reset` empties between tests, children first.
///
/// Every table [`AUTH_MIGRATIONS`] creates but the two singletons the reset
/// rewrites in place instead: `app_settings` (its one row back to the
/// production defaults) and `bootstrap_lock` (flipped to bootstrapped, since
/// the reset seeds a keeper). Children come before the rows they reference, so
/// each `DELETE FROM` the reset issues is FK-safe in turn.
///
/// Twin of `fuz_app`'s `auth_integration_truncate_tables`
/// (`testing/db.ts`): the same tables, in an order of its own there. Each
/// spine's `_testing_reset` iterates its own list.
pub const AUTH_INTEGRATION_TRUNCATE_TABLES: &[&str] = &[
    "audit_log",
    "role_grant_offer",
    "invite",
    "api_token",
    "auth_session",
    "role_grant",
    "actor",
    "account",
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The singletons [`AUTH_INTEGRATION_TRUNCATE_TABLES`] leaves out: `_testing_reset`
    /// rewrites each one's row rather than deleting it.
    const RESET_IN_PLACE: &[&str] = &["app_settings", "bootstrap_lock"];

    /// The reset list plus its in-place singletons names exactly the tables
    /// the chain's DDL leaves behind, and the tables of the columns registry
    /// (held to the live schema by `tests/columns.rs`).
    #[test]
    fn the_reset_tables_cover_every_table_the_chain_creates() {
        let reset: BTreeSet<String> = AUTH_INTEGRATION_TRUNCATE_TABLES
            .iter()
            .map(|t| (*t).to_owned())
            .collect();
        assert_eq!(
            reset.len(),
            AUTH_INTEGRATION_TRUNCATE_TABLES.len(),
            "a table listed twice"
        );
        let in_place: BTreeSet<String> = RESET_IN_PLACE.iter().map(|t| (*t).to_owned()).collect();
        assert!(
            reset.is_disjoint(&in_place),
            "a table both deleted and kept"
        );
        let covered: BTreeSet<String> = reset.union(&in_place).cloned().collect();
        assert_eq!(
            covered,
            fuz_testing::migration_created_tables(&AUTH_MIGRATIONS),
            "AUTH_INTEGRATION_TRUNCATE_TABLES + the in-place singletons vs the DDL"
        );
        let registry: BTreeSet<String> = AUTH_COLUMN_PROJECTIONS
            .projections
            .iter()
            .map(|(table, _)| *table)
            .chain(AUTH_COLUMN_PROJECTIONS.exempt.iter().copied())
            .map(str::to_owned)
            .collect();
        assert_eq!(
            covered, registry,
            "AUTH_INTEGRATION_TRUNCATE_TABLES + the in-place singletons vs AUTH_COLUMN_PROJECTIONS"
        );
    }

    #[test]
    fn the_sql_is_the_text_both_spines_run() {
        fuz_testing::assert_migration_sql_hashes(&AUTH_MIGRATIONS);
    }

    /// As the TS namespace is declared.
    #[test]
    fn the_namespace_is_append_only() {
        const { assert!(!AUTH_MIGRATIONS.editable) }
    }

    /// The scope sentinels are written twice: as constants, which the
    /// `ON CONFLICT` targets interpolate, and as literals in the frozen text of
    /// the partial unique indexes those targets must match.
    #[test]
    fn the_unique_indexes_read_a_null_scope_as_the_constants() {
        let coalesced = |prefix: &str| -> Vec<&str> {
            MIGRATIONS
                .iter()
                .flat_map(|m| m.sql.split(prefix).skip(1))
                .map(|rest| rest.split('\'').next().unwrap_or_default())
                .collect()
        };
        assert_eq!(
            coalesced("COALESCE(scope_kind, '"),
            [crate::ROLE_GRANT_OFFER_SCOPE_KIND_GLOBAL_TOKEN; 2],
        );
        assert_eq!(
            coalesced("COALESCE(scope_id, '"),
            [crate::ROLE_GRANT_OFFER_SCOPE_SENTINEL_UUID; 2],
        );
    }
}
