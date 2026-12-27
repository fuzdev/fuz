//! Identity-tracked migration runner.
//!
//! Algorithm (ported from `fuz_app/src/lib/db/migrate.ts`):
//!
//! 1. Create the `schema_version` table, or add its `checksum` column to one
//!    created without it.
//! 2. For each namespace, hold a session `pg_advisory_lock` on one
//!    connection taken out of the pool for the run and exempt from its
//!    session timeouts (a lock wait is bounded at a minute), keyed by a djb2 hash of the namespace name's UTF-8
//!    bytes as a `bigint` — the key the TS twin's transaction-scoped
//!    `pg_advisory_xact_lock` takes, so the two spines serialize against
//!    each other. A lock that fails fails the run, naming the namespace
//!    ([`MigrationError::LockFailed`]).
//! 3. Read applied rows ordered by `sequence`. **Length-check before
//!    name-verify** — a binary-older case with a rename in the overlap
//!    would otherwise fire `name-divergence-at-N` first and the operator
//!    would chase a phantom source-revert.
//! 4. Name-prefix verify: applied names must equal the first
//!    `applied.len()` entries of the code's migration array.
//! 5. Compare each recorded checksum with the code's ([`migration_checksum`]).
//!    A recorded one is the text the row is accepted as: the text that ran,
//!    or the one a person brought the database to by hand. One that differs
//!    means this build carries another text, the entry having been edited
//!    since or this build being the older one: an append-only namespace
//!    refuses, and an editable one ([`MigrationNamespace::editable`]) logs a
//!    warning for each such entry and goes on. A row with no checksum passes and is never given
//!    one: nothing in the database says what text it ran.
//! 6. Run the pending tail in a single chain transaction. Each
//!    migration's row is inserted with `sequence = max(sequence) + 1` and its
//!    checksum. Any failure rolls back the chain.
//!
//! **Forward-only**: no down-migrations. Whether a shipped entry may change
//! is its namespace's rule ([`MigrationNamespace::editable`]).
//!
//! **Concurrency**: the per-namespace advisory lock is what serializes
//! concurrent boots, this spine's or the TS twin's, over one database:
//! the second waits for the first's chain to commit, then reads it
//! applied. The `(namespace, name)` PK on `schema_version` only keeps a
//! migration from recording twice; without the lock, two chains running
//! at once collide on their own DDL and the loser's boot fails. The
//! `schema_version` DDL runs before the lock and tolerates a concurrent
//! boot creating the table (`23505`, `42P07`, `42710`).
//!
//! **Atomicity**: a namespace's pending migrations commit together, so a
//! failure before that commit rolls back all of them. Namespaces are
//! independent: a later namespace's failure does not roll back an earlier
//! namespace that already committed.

use std::time::Duration;

use deadpool_postgres::ClientWrapper;

use crate::error::{DbError, MigrationError};
use crate::migration_schema::{
    Migration, MigrationNamespace, MigrationResult, assert_namespace_ownership, migration_checksum,
};
use crate::pool::{Pool, commit_checked};
use crate::status::{
    AppliedMigration, ChecksumMismatch, find_checksum_mismatches, namespace_divergence,
    schema_version_has_checksum,
};

const SCHEMA_VERSION_DDL: &str = "
CREATE TABLE IF NOT EXISTS schema_version (
  namespace  TEXT        NOT NULL,
  name       TEXT        NOT NULL,
  sequence   INTEGER     NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  checksum   TEXT,
  PRIMARY KEY (namespace, name),
  UNIQUE (namespace, sequence)
)";

/// Create the `schema_version` table, or add its `checksum` column to one
/// created without it. It runs before any namespace's lock, so concurrent boots
/// run it at once.
///
/// `client` is a [`migration_client`], whose lock wait the `ALTER` needs: it
/// takes the table's exclusive lock, which another boot's chain can hold off for
/// as long as its migrations take. So it runs only when the column is absent.
async fn ensure_schema_version_table(client: &ClientWrapper) -> Result<(), DbError> {
    // `CREATE TABLE IF NOT EXISTS` is not transactionally race-free
    // against itself in `PostgreSQL` — concurrent boots can both pass
    // the existence check and then collide on the `pg_type` catalog's
    // `(typname, typnamespace)` unique index. Tolerate the unique
    // violation (23505) and the duplicate table or object (42P07 /
    // 42710), logged at debug; any other error propagates.
    if let Err(err) = client.batch_execute(SCHEMA_VERSION_DDL).await {
        let code = err.code().map(tokio_postgres::error::SqlState::code);
        match code {
            Some("23505" | "42P07" | "42710") => {
                tracing::debug!(?code, "schema_version DDL raced; another boot won");
            }
            _ => return Err(err.into()),
        }
    }
    if !schema_version_has_checksum(client).await? {
        // `IF NOT EXISTS` looks for the column once it holds the lock, so the
        // later of two boots adds nothing
        client
            .batch_execute("ALTER TABLE schema_version ADD COLUMN IF NOT EXISTS checksum TEXT")
            .await?;
    }
    Ok(())
}

/// The warning [`run_migrations`] logs for an edited entry of an editable
/// namespace. The TS runner logs the same text.
fn checksum_warning(namespace: &str, mismatch: &ChecksumMismatch) -> String {
    let ChecksumMismatch {
        position: i,
        name,
        applied,
        expected,
    } = mismatch;
    format!(
        "migration namespace \"{namespace}\": applied[{i}] (\"{name}\") is recorded with checksum \
         {applied} but code[{i}] has {expected}. The entry's text changed between the build that \
         ran it here and this one, so the database may not have the shape this code expects. \
         Hint: if this build is the older one, run the newer; otherwise bring the database to \
         that shape by hand, then set the row's checksum to the code's; a database with nothing to keep \
         can be dropped and re-bootstrapped instead."
    )
}

/// Compute a stable advisory lock key from a namespace string.
///
/// djb2 over the name's UTF-8 bytes in wrapping `i32` arithmetic, as the TS
/// twin's `namespace_lock_key` computes it, widened to the `bigint`
/// `pg_advisory_lock(bigint)` takes. Sign-extending keeps the TS key's value:
/// TS sends its `int32` number as the same `bigint`.
fn namespace_lock_key(namespace: &str) -> i64 {
    let mut hash: i32 = 5381;
    for byte in namespace.bytes() {
        // Wrapping arithmetic mirrors the JS `| 0` int32 coercion.
        hash = hash
            .wrapping_shl(5)
            .wrapping_add(hash)
            .wrapping_add(i32::from(byte));
    }
    i64::from(hash)
}

/// How long the runner waits for a lock, its namespaces' advisory locks
/// included: another boot's migrations can take a while. Finite, so a boot
/// behind a stuck one fails rather than hangs. Twin of the TS
/// `MIGRATION_LOCK_TIMEOUT_MS`.
const MIGRATION_LOCK_TIMEOUT: Duration = Duration::from_secs(60);

/// Check a client out for migrating, exempt from the pool's session timeouts.
///
/// A migration may run or wait longer than a request may. The client leaves
/// the pool for good ([`deadpool_postgres::Object::take`]): its settings never
/// reach a request, and its connection closes when the run ends, however it
/// ends, so a lock it still holds goes with its session. A cancelled run's
/// session outlasts it until the statement it was in ends.
async fn migration_client(pool: &Pool) -> Result<ClientWrapper, DbError> {
    let client = deadpool_postgres::Object::take(pool.get().await?);
    client
        .batch_execute(&format!(
            "SET statement_timeout = 0; SET idle_in_transaction_session_timeout = 0; \
             SET lock_timeout = {}",
            MIGRATION_LOCK_TIMEOUT.as_millis()
        ))
        .await?;
    Ok(client)
}

/// Run `locked` holding the namespace's session-scoped advisory lock on
/// `client`, taking and releasing it on that one client.
///
/// The lock is bound as `i64`: `pg_advisory_lock($1)` resolves to the
/// `bigint` overload, which an `i32` parameter fails to bind. A failed lock
/// fails the run with [`MigrationError::LockFailed`], since the lock is what
/// serializes concurrent boots. A failed unlock fails the run, the run's own
/// error winning over it; the caller drops `client`, which closes its
/// connection and the session's lock with it.
async fn with_namespace_lock<T>(
    client: &mut ClientWrapper,
    namespace: &str,
    locked: impl AsyncFnOnce(&mut ClientWrapper) -> Result<T, DbError>,
) -> Result<T, DbError> {
    let key = namespace_lock_key(namespace);
    client
        .execute("SELECT pg_advisory_lock($1)", &[&key])
        .await
        .map_err(|source| MigrationError::LockFailed {
            namespace: namespace.to_owned(),
            source,
        })?;
    let outcome = locked(client).await;
    match client
        .execute("SELECT pg_advisory_unlock($1)", &[&key])
        .await
    {
        Ok(_) => outcome,
        Err(err) => {
            tracing::warn!(
                namespace,
                // `Display` prints only the driver error's kind
                error = ?err,
                "migration advisory unlock failed; closing its connection"
            );
            outcome.and(Err(err.into()))
        }
    }
}

/// Verify each namespace bears a [`crate::RESERVED_NAMESPACES`] name exactly
/// when a spine crate built it ([`MigrationNamespace::spine`]).
///
/// A spine namespace must also be in its own mode
/// ([`MigrationNamespace::editable`]).
///
/// [`run_migrations`] and [`baseline`] run this first; a server assembly calls
/// it to refuse a bad chain before it opens a connection.
///
/// # Errors
///
/// Returns [`DbError::Migration`] ([`MigrationError::NamespaceReserved`] /
/// [`MigrationError::NamespaceNotReserved`] /
/// [`MigrationError::NamespaceModeChanged`]) naming the first offending
/// namespace.
pub fn assert_migration_namespaces(namespaces: &[MigrationNamespace]) -> Result<(), DbError> {
    namespaces.iter().try_for_each(assert_namespace_ownership)
}

/// Run pending migrations for each namespace.
///
/// Refuses the whole list, before touching the database, when a consumer
/// namespace ([`MigrationNamespace::new`]) bears a [`crate::RESERVED_NAMESPACES`]
/// name (e.g. a consumer accidentally choosing `"fuz_cell"`) — only the spine
/// crate's own [`MigrationNamespace::spine`] namespace runs under one.
///
/// Logs a warning for each entry of an editable namespace
/// ([`MigrationNamespace::editable`]) whose recorded checksum differs from the
/// code's, on every run.
///
/// # Errors
///
/// [`DbError::Migration`] carrying:
/// - [`MigrationError::NamespaceReserved`] / [`MigrationError::NamespaceNotReserved`]
///   when a reserved name is claimed by a consumer namespace (or a spine-built
///   one is unreserved), or [`MigrationError::NamespaceModeChanged`] when a
///   spine namespace's mode isn't its own.
/// - [`MigrationError::Diverged`] when the tracker diverges from the code's
///   list: [`Divergence::BinaryOlder`](crate::Divergence::BinaryOlder)
///   (`binary-older-than-db`) when the database has more applied migrations
///   than the code knows, [`Divergence::NameMismatch`](crate::Divergence::NameMismatch)
///   (`name-divergence-at-N`) when an applied name doesn't match the
///   corresponding code-side name,
///   [`Divergence::ChecksumMismatch`](crate::Divergence::ChecksumMismatch)
///   (`checksum-mismatch`) when the recorded checksum of an append-only
///   namespace's entry differs from the code's.
/// - [`MigrationError::LockFailed`] (`migration-lock-failed`) when taking a
///   namespace's advisory lock fails; the driver error is its source.
/// - [`MigrationError::Failed`] (`migration-failed`) when a DDL body errors
///   during the chain transaction.
/// - [`MigrationError::SequenceExhausted`] (`migration-failed`) when the
///   tracker's last `sequence` leaves none for a pending migration.
///
/// Otherwise:
/// - [`DbError::PoolGet`] / [`DbError::Postgres`] / [`DbError::CommitFailed`]
///   for driver-level failures.
///
/// A failed advisory unlock after a namespace's chain committed also returns
/// [`DbError::Postgres`], so the caller sees a failed run although that
/// namespace's migrations landed (later namespaces did not run). That is
/// safe: the unlock's connection is closed, releasing the lock, and a re-run
/// finds that namespace applied and goes on to the rest.
pub async fn run_migrations(
    pool: &Pool,
    namespaces: &[MigrationNamespace],
) -> Result<Vec<MigrationResult>, DbError> {
    assert_migration_namespaces(namespaces)?;

    let mut client = migration_client(pool).await?;

    ensure_schema_version_table(&client).await?;

    let mut results: Vec<MigrationResult> = Vec::new();

    for ns in namespaces {
        let result = run_namespace(&mut client, ns).await?;
        if let Some(r) = result {
            results.push(r);
        }
    }

    Ok(results)
}

async fn run_namespace(
    client: &mut ClientWrapper,
    ns: &MigrationNamespace,
) -> Result<Option<MigrationResult>, DbError> {
    with_namespace_lock(client, ns.name, async |client| {
        run_namespace_locked(client, ns).await
    })
    .await
}

async fn run_namespace_locked(
    client: &mut ClientWrapper,
    ns: &MigrationNamespace,
) -> Result<Option<MigrationResult>, DbError> {
    let applied_rows = client
        .query(
            "SELECT name, sequence, checksum FROM schema_version
             WHERE namespace = $1
             ORDER BY sequence ASC",
            &[&ns.name],
        )
        .await?;

    let applied: Vec<AppliedMigration> = applied_rows
        .iter()
        .map(|row| AppliedMigration {
            name: row.get("name"),
            checksum: row.get("checksum"),
        })
        .collect();

    // Steps 3-5: length check, name-prefix verify, checksums — the classifier
    // `db status` reports with
    if let Some(divergence) = namespace_divergence(ns, &applied) {
        return Err(MigrationError::Diverged {
            namespace: ns.name.to_owned(),
            divergence,
        }
        .into());
    }

    if ns.editable {
        for mismatch in find_checksum_mismatches(ns, &applied) {
            tracing::warn!("{}", checksum_warning(ns.name, &mismatch));
        }
    }

    // up-to-date case
    if applied.len() == ns.migrations.len() {
        return Ok(None);
    }

    // Step 6: run pending tail in a single chain-tx
    let mut last_sequence: Option<i32> = applied_rows.last().map(|row| row.get("sequence"));
    let mut applied_names: Vec<String> = Vec::new();

    let tx = client.transaction().await?;

    for (i, migration) in ns.migrations.iter().enumerate().skip(applied.len()) {
        // Computed when a migration needs it: the last one may take the maximum.
        let Some(sequence) = last_sequence.map_or(Some(0), |seq| seq.checked_add(1)) else {
            let _ = tx.rollback().await;
            return Err(MigrationError::SequenceExhausted {
                namespace: ns.name.to_owned(),
                name: migration.name.to_owned(),
            }
            .into());
        };
        if let Err(err) = run_one_migration(&tx, ns.name, migration, sequence).await {
            // Best-effort: rollback (the `tx` drop also rolls back).
            let _ = tx.rollback().await;
            return Err(MigrationError::Failed {
                namespace: ns.name.to_owned(),
                name: migration.name.to_owned(),
                index: i,
                source: err,
            }
            .into());
        }
        applied_names.push(migration.name.to_owned());
        last_sequence = Some(sequence);
    }

    commit_checked(tx).await?;

    Ok(Some(MigrationResult {
        namespace: ns.name,
        applied_names,
    }))
}

async fn run_one_migration(
    tx: &tokio_postgres::Transaction<'_>,
    namespace: &str,
    migration: &Migration,
    sequence: i32,
) -> Result<(), tokio_postgres::Error> {
    tx.batch_execute(migration.sql).await?;
    tx.execute(
        "INSERT INTO schema_version (namespace, name, sequence, checksum)
         VALUES ($1, $2, $3, $4)",
        &[
            &namespace,
            &migration.name,
            &sequence,
            &migration_checksum(migration.sql),
        ],
    )
    .await?;
    Ok(())
}

/// Record migration names as already-applied **without executing them**.
///
/// Used to promote an existing schema (e.g. produced by an out-of-band
/// bootstrap, or a hand-applied DDL set) into the identity tracker.
/// `baseline()` **trusts the caller-supplied list** — it does not
/// verify the schema actually matches what the named migrations would
/// have produced. Pair with a schema-assertion script post-baseline
/// before re-enabling traffic. The rows carry no checksum for the same reason,
/// so a later edit to a baselined entry goes unseen.
///
/// Contract:
/// - Creates the `schema_version` table if missing.
/// - Acquires the same per-namespace advisory lock as
///   [`run_migrations`].
/// - Refuses if any tracker rows already exist *for this namespace*
///   (lets multi-call baseline scripts resume after partial failure).
/// - Verifies `names` is a prefix of `namespace.migrations[].name`.
/// - Writes sequences `0..names.len()-1` in one transaction.
///
/// # Errors
///
/// - [`DbError::Migration`] carrying the same reserved-name refusal as
///   [`run_migrations`].
/// - [`DbError::Migration`] carrying [`MigrationError::BaselineNameNotInCode`],
///   [`MigrationError::BaselineNameOutOfOrder`],
///   [`MigrationError::BaselineNamespacePopulated`],
///   [`MigrationError::BaselineTooManyNames`], or
///   [`MigrationError::LockFailed`] (as in [`run_migrations`]).
/// - Pool / driver errors as elsewhere.
pub async fn baseline(
    pool: &Pool,
    namespace: &MigrationNamespace,
    names: &[&str],
) -> Result<(), DbError> {
    assert_namespace_ownership(namespace)?;

    let mut client = migration_client(pool).await?;

    ensure_schema_version_table(&client).await?;

    let code_names: Vec<&str> = namespace.migrations.iter().map(|m| m.name).collect();

    // Validate every supplied name exists in code.
    for name in names {
        if !code_names.contains(name) {
            return Err(MigrationError::BaselineNameNotInCode {
                namespace: namespace.name.to_owned(),
                name: (*name).to_owned(),
            }
            .into());
        }
    }

    // Validate names is a prefix of code_names.
    for (i, name) in names.iter().enumerate() {
        if code_names.get(i) != Some(name) {
            return Err(MigrationError::BaselineNameOutOfOrder {
                namespace: namespace.name.to_owned(),
                position: i,
                name: (*name).to_owned(),
                expected: code_names.get(i).map(|n| (*n).to_owned()),
            }
            .into());
        }
    }

    with_namespace_lock(&mut client, namespace.name, async |client| {
        baseline_locked(client, namespace, names).await
    })
    .await
}

async fn baseline_locked(
    client: &mut ClientWrapper,
    namespace: &MigrationNamespace,
    names: &[&str],
) -> Result<(), DbError> {
    let existing = client
        .query(
            "SELECT name FROM schema_version WHERE namespace = $1 LIMIT 1",
            &[&namespace.name],
        )
        .await?;

    if !existing.is_empty() {
        return Err(MigrationError::BaselineNamespacePopulated {
            namespace: namespace.name.to_owned(),
        }
        .into());
    }

    let tx = client.transaction().await?;
    for (i, name) in names.iter().enumerate() {
        let sequence = i32::try_from(i).map_err(|_| MigrationError::BaselineTooManyNames)?;
        tx.execute(
            "INSERT INTO schema_version (namespace, name, sequence)
             VALUES ($1, $2, $3)",
            &[&namespace.name, name, &sequence],
        )
        .await?;
    }
    commit_checked(tx).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use fuz_testing::{LogCapture, TestEngine, TestingDbOptions};

    use super::{
        ChecksumMismatch, checksum_warning, migration_client, namespace_lock_key,
        with_namespace_lock,
    };

    /// A failed unlock's log line says why, not only that the driver failed:
    /// a run left in an aborted transaction has its unlock refused.
    #[tokio::test]
    async fn a_failed_unlock_logs_the_servers_message() {
        let pool = TestingDbOptions {
            suite: "fuz_db",
            migrations: &[],
            setup_sql: None,
            engine: TestEngine::Any,
        }
        .open()
        .await;
        let mut client = migration_client(&pool).await.unwrap();
        let log = LogCapture::start();
        let result = with_namespace_lock(&mut client, "unlock_ns", async |client| {
            client.batch_execute("BEGIN").await?;
            client.batch_execute("SELECT 1/0").await.unwrap_err();
            Ok(())
        })
        .await;
        assert!(result.is_err(), "the failed unlock fails the run");
        let warnings = log.at(tracing::Level::WARN);
        assert_eq!(warnings.len(), 1, "{warnings:#?}");
        assert_eq!(
            warnings[0].message,
            "migration advisory unlock failed; closing its connection"
        );
        assert_eq!(warnings[0].field("namespace"), Some("unlock_ns"));
        let error = warnings[0].field("error").unwrap();
        assert!(
            error.contains("current transaction is aborted"),
            "the server's message is in the line: {error}"
        );
    }

    /// The TS runner's text, pinned in `fuz_app`'s `migrate.db.test.ts`.
    #[test]
    fn checksum_warning_renders_its_exact_text() {
        let mismatch = ChecksumMismatch {
            position: 1,
            name: "m1".to_owned(),
            applied: "aa".to_owned(),
            expected: "bb".to_owned(),
        };
        assert_eq!(
            checksum_warning("sum_ns", &mismatch),
            "migration namespace \"sum_ns\": applied[1] (\"m1\") is recorded with checksum aa but code[1] \
             has bb. The entry's text changed between the build that ran it here and this one, so \
             the database may not have the shape this code expects. Hint: if this build is the \
             older one, run the newer; otherwise bring the database to that shape by hand, then \
             set the row's checksum to the code's; a database with nothing to keep can be dropped and \
             re-bootstrapped instead."
        );
    }

    /// The same vectors pin the TS twin's `namespace_lock_key`
    /// (`fuz_app`'s `migrate.lock.test.ts`): one namespace, one `bigint`
    /// key on both spines, so their locks conflict. The spine namespaces
    /// hash negative, which pins the sign extension; the non-ASCII name
    /// pins hashing UTF-8 bytes.
    #[test]
    fn namespace_lock_key_matches_the_ts_twin() {
        assert_eq!(namespace_lock_key("fuz_auth"), -271_612_341);
        assert_eq!(namespace_lock_key("fuz_cell"), -271_558_151);
        assert_eq!(namespace_lock_key("fuz_facts"), -368_079_798);
        assert_eq!(namespace_lock_key("café"), 255_161_979);
    }
}
