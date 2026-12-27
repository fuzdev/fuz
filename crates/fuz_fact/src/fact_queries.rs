//! Raw queries against `fact` and `fact_ref`.
//!
//! Twin of the canonical TS `db/fact_queries.ts`: `deps`-first (here: a
//! `GenericClient`, so the same fn runs over a pooled client or a
//! transaction), no audit side effects, idempotent mutations
//! (`ON CONFLICT DO NOTHING`). Higher-level lifecycle (verify-on-read,
//! embedded-vs-disk routing, the streaming CAS) lives in
//! [`crate::fact_store`]; these are deliberately mechanical.
//! [`unlink_deleted_fact_files`] is the one function here that touches the
//! disk, and it has no TS twin.
//!
//! Hashes bind as their `blake3:<hex>` prefixed string; callers hold a
//! [`fuz_crypto::ContentHash`] and the functions stringify internally.

use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use deadpool_postgres::GenericClient;
use fuz_crypto::ContentHash;
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns};

use crate::disk::{fact_disk_join, parse_file_fact_url};
use crate::error::FactError;

/// The `fact` table's columns.
///
/// Twin of `fuz_app`'s `FACT_COLUMNS` (same names, same order). The
/// `columns` integration test asserts this names every live column. The row
/// reads below derive their projections from it (`omit_columns`), so a
/// column added to the DDL reaches them through the const; `fact_ref` and
/// `memo` carry no const — they're read as hash lists, never as rows.
pub const FACT_COLUMNS: [&str; 6] = [
    "hash",
    "bytes",
    "external_url",
    "content_type",
    "size",
    "created_at",
];

/// Full `fact` row including the embedded `bytes` payload.
#[derive(Debug, Clone)]
pub struct FactRow {
    pub bytes: Option<Vec<u8>>,
    pub external_url: Option<String>,
    pub content_type: Option<String>,
    pub size: i64,
    pub created_at: String,
}

/// Metadata-only `fact` row — skips the (potentially large) `bytes` column.
#[derive(Debug, Clone)]
pub struct FactMetaRow {
    pub external_url: Option<String>,
    pub content_type: Option<String>,
    pub size: i64,
    pub created_at: String,
}

/// The [`FactRow`] column list — [`FACT_COLUMNS`] minus `hash` (the caller
/// looked the row up by it). A literal so [`decode_fact_row`] can `col!`
/// into it; the unit test pins it to the `omit_columns` derivation.
const FACT_ROW_COLUMNS: [&str; 5] = [
    "bytes",
    "external_url",
    "content_type",
    "size",
    "created_at",
];

/// The [`FactRow`] projection ([`FACT_ROW_COLUMNS`]), `created_at` as the
/// ISO-8601 wire string.
fn fact_row_columns() -> String {
    qualify_columns(
        &FACT_ROW_COLUMNS,
        "fact",
        iso8601_timestamp_expr(&FACT_ROW_COLUMNS, &["created_at"], "fact"),
    )
}

/// Decode the [`fact_row_columns`] projection positionally.
fn decode_fact_row(row: &tokio_postgres::Row) -> FactRow {
    FactRow {
        bytes: row.get(col!(FACT_ROW_COLUMNS, "bytes")),
        external_url: row.get(col!(FACT_ROW_COLUMNS, "external_url")),
        content_type: row.get(col!(FACT_ROW_COLUMNS, "content_type")),
        size: row.get(col!(FACT_ROW_COLUMNS, "size")),
        created_at: row.get(col!(FACT_ROW_COLUMNS, "created_at")),
    }
}

/// The [`FactMetaRow`] column list — [`FACT_COLUMNS`] minus `hash` and the
/// payload `bytes`. A literal so [`decode_fact_meta_row`] can `col!` into
/// it; the unit test pins it to the `omit_columns` derivation.
const FACT_META_COLUMNS: [&str; 4] = ["external_url", "content_type", "size", "created_at"];

/// The [`FactMetaRow`] projection ([`FACT_META_COLUMNS`]), `created_at` as
/// the ISO-8601 wire string.
fn fact_meta_columns() -> String {
    qualify_columns(
        &FACT_META_COLUMNS,
        "fact",
        iso8601_timestamp_expr(&FACT_META_COLUMNS, &["created_at"], "fact"),
    )
}

/// Decode the [`fact_meta_columns`] projection positionally.
fn decode_fact_meta_row(row: &tokio_postgres::Row) -> FactMetaRow {
    FactMetaRow {
        external_url: row.get(col!(FACT_META_COLUMNS, "external_url")),
        content_type: row.get(col!(FACT_META_COLUMNS, "content_type")),
        size: row.get(col!(FACT_META_COLUMNS, "size")),
        created_at: row.get(col!(FACT_META_COLUMNS, "created_at")),
    }
}

/// The `(size, external_url)` of a deleted fact — the caller unlinks the disk
/// file (if any) and tallies freed bytes.
#[derive(Debug, Clone)]
pub struct FactDeleted {
    pub size: i64,
    pub external_url: Option<String>,
}

/// Bind params for [`query_put_fact`].
///
/// The `fact_storage_present` CHECK requires *at least one* of `bytes` /
/// `external_url` (it's an `OR`, byte-identical to the canonical TS DDL); the
/// store writes exactly one by discipline (embedded XOR disk), so the caller
/// passes one and leaves the other `None`.
#[derive(Debug)]
pub struct PutFactInput<'a> {
    pub hash: &'a ContentHash,
    pub bytes: Option<&'a [u8]>,
    pub external_url: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub size: i64,
}

/// Idempotently insert a fact row. Returns `true` when a new row landed,
/// `false` when one already existed (the caller uses this to decide whether to
/// also write `fact_ref`).
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_put_fact<C: GenericClient + ?Sized>(
    client: &C,
    input: &PutFactInput<'_>,
) -> Result<bool, FactError> {
    let hash = input.hash.to_prefixed();
    let inserted = client
        .query_opt(
            "INSERT INTO fact (hash, bytes, external_url, content_type, size) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (hash) DO NOTHING \
             RETURNING hash",
            &[
                &hash,
                &input.bytes,
                &input.external_url,
                &input.content_type,
                &input.size,
            ],
        )
        .await?;
    Ok(inserted.is_some())
}

/// Idempotently insert declared refs. No-ops on collisions; skips the round
/// trip when `targets` is empty.
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_put_fact_refs<C: GenericClient + ?Sized>(
    client: &C,
    source: &ContentHash,
    targets: &[ContentHash],
) -> Result<(), FactError> {
    if targets.is_empty() {
        return Ok(());
    }
    let source = source.to_prefixed();
    let target_strings: Vec<String> = targets.iter().map(ContentHash::to_prefixed).collect();
    client
        .execute(
            "INSERT INTO fact_ref (source_hash, target_hash) \
             SELECT $1::text, unnest($2::text[]) \
             ON CONFLICT (source_hash, target_hash) DO NOTHING",
            &[&source, &target_strings],
        )
        .await?;
    Ok(())
}

/// Fetch a fact's full row (including embedded `bytes`).
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_get_fact<C: GenericClient + ?Sized>(
    client: &C,
    hash: &ContentHash,
) -> Result<Option<FactRow>, FactError> {
    let hash = hash.to_prefixed();
    let sql = format!(
        "SELECT {columns} FROM fact WHERE hash = $1",
        columns = fact_row_columns(),
    );
    let row = client.query_opt(&sql, &[&hash]).await?;
    Ok(row.map(|row| decode_fact_row(&row)))
}

/// Fetch metadata only — skips the `bytes` column.
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_get_fact_meta<C: GenericClient + ?Sized>(
    client: &C,
    hash: &ContentHash,
) -> Result<Option<FactMetaRow>, FactError> {
    let hash = hash.to_prefixed();
    let sql = format!(
        "SELECT {columns} FROM fact WHERE hash = $1",
        columns = fact_meta_columns(),
    );
    let row = client.query_opt(&sql, &[&hash]).await?;
    Ok(row.map(|row| decode_fact_meta_row(&row)))
}

/// Cheap existence check, backed by the `fact` PK index.
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_has_fact<C: GenericClient + ?Sized>(
    client: &C,
    hash: &ContentHash,
) -> Result<bool, FactError> {
    let hash = hash.to_prefixed();
    let row = client
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM fact WHERE hash = $1) AS exists",
            &[&hash],
        )
        .await?;
    Ok(row.get::<_, bool>(0))
}

/// List declared target hashes for a source fact (order unspecified).
///
/// Returns the raw stored strings — `fact_ref.target_hash` is unconstrained
/// (federation: a target may be a fact stored on another instance, in any hash
/// form), so this does not force a `ContentHash` parse.
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_get_fact_refs<C: GenericClient + ?Sized>(
    client: &C,
    source: &ContentHash,
) -> Result<Vec<String>, FactError> {
    let source = source.to_prefixed();
    let rows = client
        .query(
            "SELECT target_hash FROM fact_ref WHERE source_hash = $1",
            &[&source],
        )
        .await?;
    Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
}

/// Lock the `fact` rows stored under `hashes` `FOR KEY SHARE`, in hash order,
/// in one statement; a hash with no row locks nothing.
///
/// The lock a write takes on each fact it is about to reference, before it
/// reads possession ([`crate::query_fact_holder_unheld`]), held to its
/// commit: it is the weakest lock that conflicts with the orphan sweep's
/// `FOR UPDATE` ([`query_orphan_facts_delete`]), so the sweep skips a fact a
/// write holds, a write that reaches a fact the sweep holds waits and then
/// finds it (and its holders) gone, and writes naming one fact don't wait on
/// each other. Cell ref admission (`fuz_cell_actions`) takes it on each new
/// ref; an app's typed reference takes it before its possession read. The
/// caller has checked the fact chain exists. Hashes are the stored strings,
/// compared as text.
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_fact_lock_key_share<C: GenericClient + ?Sized>(
    client: &C,
    hashes: &[String],
) -> Result<(), FactError> {
    client
        .execute(
            "SELECT hash FROM fact WHERE hash = ANY($1::text[]) ORDER BY hash FOR KEY SHARE",
            &[&hashes],
        )
        .await?;
    Ok(())
}

/// Drop a fact row. Cascades `fact_ref` rows (by `source_hash`) and
/// `fact_holder` rows. Returns the deleted row's `(size, external_url)` for
/// disk unlink + byte tallying, or `None` when no row matched (idempotent).
///
/// Low-level: it takes no lock and checks nothing, so it deletes a fact a live
/// cell still references. The orphan sweep is [`query_orphan_facts_delete`].
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_delete_fact<C: GenericClient + ?Sized>(
    client: &C,
    hash: &ContentHash,
) -> Result<Option<FactDeleted>, FactError> {
    let hash = hash.to_prefixed();
    let row = client
        .query_opt(
            "DELETE FROM fact WHERE hash = $1 RETURNING size, external_url",
            &[&hash],
        )
        .await?;
    Ok(row.map(|row| FactDeleted {
        size: row.get(0),
        external_url: row.get(1),
    }))
}

/// An orphan fact the sweep deleted (no active cell's `refs` and no row of the
/// caller's [`FactReferenceColumn`]s named it).
#[derive(Debug, Clone)]
pub struct OrphanFact {
    pub hash: String,
    pub size: i64,
    pub external_url: Option<String>,
}

/// Summary + sample of the orphan set, for the admin preview.
#[derive(Debug, Clone)]
pub struct OrphanFactsFindResult {
    pub count: i64,
    pub total_size_bytes: i64,
    pub sample: Vec<OrphanFactSample>,
}

/// A sampled orphan row shown in the admin preview.
#[derive(Debug, Clone)]
pub struct OrphanFactSample {
    pub hash: String,
    pub size: i64,
    pub created_at: String,
    pub external_url: Option<String>,
}

/// A table column that references facts by hash — an app's own typed
/// reference to a fact, outside `cell.refs` (an attachment row, say), which the
/// orphan queries must count as keeping the fact alive.
///
/// Each one adds `AND NOT EXISTS (SELECT 1 FROM <table> r WHERE r.<column> =
/// f.hash)` beside the live-cell clause, in every place the orphan predicate
/// is spliced: the count and the sample of [`query_orphan_facts_find`], and
/// the lock and the recheck-and-delete of [`query_orphan_facts_delete`].
/// Identifiers can't be bound as parameters, so `table` and `column` are
/// interpolated; each query refuses the whole call with
/// [`FactError::InvalidReferenceColumn`] before it runs any SQL when either fails
/// [`fuz_db::is_valid_sql_identifier`] — never quoted, never guessed at —
/// and with [`FactError::ReservedReferenceTable`] when `table` is one of the
/// fact store's own, [`FACT_STORE_TABLES`].
///
/// # The contract a referencing table meets
///
/// - **A foreign key from `column` to `fact(hash)`.** It is the lock the
///   sweep meets: inserting a referencing row takes the `fact` row `FOR KEY
///   SHARE` for its FK check and holds it to the insert's commit. The sweep
///   takes its candidates `FOR UPDATE SKIP LOCKED`, which conflicts, so a
///   fact an uncommitted row is referencing is skipped; and an insert that
///   reaches a fact the sweep holds waits, then fails its FK check once the
///   delete commits — loud, never a reference to a missing fact. A table
///   without the FK takes no lock, and a sweep can delete a fact under a
///   referencing row it can't yet see. `ON DELETE RESTRICT` (or the default
///   `NO ACTION`) is the right action. The sweep never deletes a fact a
///   committed row references, so the action fires only for a delete that
///   didn't check the table, such as [`query_delete_fact`] or a sweep that
///   wasn't told about the table. That delete then fails rather than cascading
///   the app's rows away.
/// - **An index on `column`**, which the predicate looks up by `fact.hash`.
/// - **The stored `blake3:<hex>` form**, as `fact.hash` holds it (the FK
///   requires the same type and value).
///
/// Any row keeps its fact, a soft-deleted one included: the predicate reads
/// presence alone, so a table whose tombstones should let their facts go
/// deletes the row (or nulls the column) when it tombstones it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactReferenceColumn {
    /// The referencing table, unqualified (it resolves on the search path).
    /// Unquoted, so it folds to lowercase and can't be a reserved word.
    pub table: &'static str,
    /// The column holding the referenced fact's hash.
    pub column: &'static str,
}

/// The fact store's own tables, which a [`FactReferenceColumn`] never names.
///
/// A reference to `fact` itself keeps every fact, and one to `fact_ref`,
/// `fact_holder`, or `memo` keeps facts the store's own rules let go, so the
/// sweep would silently keep facts it should delete. Twin of `fuz_app`'s
/// `FACT_STORE_TABLES`.
pub const FACT_STORE_TABLES: &[&str] = &["fact", "fact_ref", "fact_holder", "memo"];

impl FactReferenceColumn {
    /// Check both identifiers against [`fuz_db::is_valid_sql_identifier`],
    /// and the table against [`FACT_STORE_TABLES`], the checks every orphan
    /// query runs before it interpolates them.
    fn validate(&self) -> Result<(), FactError> {
        fuz_db::assert_valid_sql_identifier(self.table)
            .map_err(FactError::InvalidReferenceColumn)?;
        fuz_db::assert_valid_sql_identifier(self.column)
            .map_err(FactError::InvalidReferenceColumn)?;
        // unquoted, so the table folds to lowercase as it resolves
        let table = self.table.to_ascii_lowercase();
        if FACT_STORE_TABLES.contains(&table.as_str()) {
            return Err(FactError::ReservedReferenceTable(self.table));
        }
        Ok(())
    }
}

/// Correlated `NOT EXISTS` over `cell` — no active (non-tombstone) cell's
/// `refs` array contains the fact's hash. Always the first clause of
/// [`orphan_fact_not_referenced_sql`].
const ORPHAN_FACT_NOT_IN_LIVE_CELL: &str = "NOT EXISTS ( \
       SELECT 1 FROM cell c \
       WHERE c.refs @> ARRAY[f.hash]::text[] \
         AND c.deleted_at IS NULL \
     )";

/// The orphan predicate's reference half: a fact is orphaned when no active
/// cell's `refs` contains its hash and no row of any of `references` names
/// it. Spliced into the orphan queries (the count, the sample, and the
/// sweep's lock and its delete) so the predicate is built in one place; each
/// query keeps its own `older_than` filter, which pairs `fact.created_at`
/// with [`ORPHAN_FACT_NOT_RECENTLY_HELD`].
///
/// # Errors
///
/// [`FactError::InvalidReferenceColumn`] when a reference names an invalid
/// identifier, [`FactError::ReservedReferenceTable`] when it names one of
/// [`FACT_STORE_TABLES`].
fn orphan_fact_not_referenced_sql(references: &[FactReferenceColumn]) -> Result<String, FactError> {
    let mut clauses = vec![ORPHAN_FACT_NOT_IN_LIVE_CELL.to_owned()];
    for reference in references {
        reference.validate()?;
        let FactReferenceColumn { table, column } = reference;
        clauses.push(format!(
            "NOT EXISTS (SELECT 1 FROM {table} r WHERE r.{column} = f.hash)"
        ));
    }
    Ok(clauses.join(" AND "))
}

/// The grace-window half of the orphan cutoff: no `fact_holder` row was
/// recorded (or refreshed) at or after `$1`. A dedup put adds no `fact` row,
/// so `fact.created_at` stays at the first insert — without this, an old
/// orphan an actor re-uploads looks stale, and a sweep between the upload and
/// the cell write that references it deletes the fact (and, by cascade, the
/// possession the write needs). A fact counts as recent when its own
/// `created_at` or any holder's is within the window. Served by
/// `idx_fact_holder_hash`.
const ORPHAN_FACT_NOT_RECENTLY_HELD: &str = "NOT EXISTS ( \
       SELECT 1 FROM fact_holder h \
       WHERE h.hash = f.hash \
         AND h.created_at >= $1::text::timestamptz \
     )";

/// The [`OrphanFactSample`] column list — the orphan listing's preview rows,
/// `created_at` as the ISO-8601 wire string. A subset of [`FACT_COLUMNS`],
/// held to it by the unit test.
const ORPHAN_FACT_SAMPLE_COLUMNS: [&str; 4] = ["hash", "size", "created_at", "external_url"];

/// The [`OrphanFact`] column list — what the orphan sweep's `DELETE` returns
/// for [`unlink_deleted_fact_files`]. A subset of [`FACT_COLUMNS`], held to it by the
/// unit test.
const ORPHAN_FACT_COLUMNS: [&str; 3] = ["hash", "size", "external_url"];

/// Compute the orphan-fact set: rows in `fact` no active (non-tombstone)
/// `cell.refs` array contains and no row of `references` names.
///
/// `references` are the app's own typed references to facts
/// ([`FactReferenceColumn`]); pass `&[]` when cells are its only fact
/// consumer.
///
/// The `cell` join is deliberately app-coupled — `fact` lives in `fuz_facts`
/// and `cell.refs` in `fuz_cell` — but `fuz_fact` references the `cell` *table*
/// only in this SQL string, never the `fuz_cell` *crate* (the layering rule
/// holds). Every app that runs the orphan queries carries the `cell` table;
/// one that references facts elsewhere too names those columns in
/// `references`.
///
/// `older_than` (RFC3339, or `None` to skip the filter) is the grace cutoff: a
/// fact passes it when both its `created_at` and every `fact_holder` row's are
/// older (a re-put refreshes the holder row); `sample_limit` caps the returned
/// sample.
///
/// # Errors
///
/// [`FactError::InvalidReferenceColumn`] when a reference names an invalid
/// identifier, and [`FactError::ReservedReferenceTable`] when its table is one
/// of [`FACT_STORE_TABLES`], both before any query runs; [`FactError::Db`] on
/// query failure.
pub async fn query_orphan_facts_find<C: GenericClient + ?Sized>(
    client: &C,
    references: &[FactReferenceColumn],
    older_than: Option<&str>,
    sample_limit: i64,
) -> Result<OrphanFactsFindResult, FactError> {
    let not_referenced = orphan_fact_not_referenced_sql(references)?;
    let summary = client
        .query_one(
            &format!(
                "SELECT COUNT(*)::bigint AS count, COALESCE(SUM(size), 0)::bigint AS total \
                 FROM fact f \
                 WHERE {not_referenced} \
                 AND ($1::text::timestamptz IS NULL \
                      OR (f.created_at < $1::text::timestamptz AND {ORPHAN_FACT_NOT_RECENTLY_HELD}))"
            ),
            &[&older_than],
        )
        .await?;
    let sample_rows = client
        .query(
            &format!(
                "SELECT {columns} \
                 FROM fact f \
                 WHERE {not_referenced} \
                 AND ($1::text::timestamptz IS NULL \
                      OR (f.created_at < $1::text::timestamptz AND {ORPHAN_FACT_NOT_RECENTLY_HELD})) \
                 ORDER BY f.created_at ASC, f.hash ASC \
                 LIMIT $2",
                columns = qualify_columns(
                    &ORPHAN_FACT_SAMPLE_COLUMNS,
                    "f",
                    iso8601_timestamp_expr(&ORPHAN_FACT_SAMPLE_COLUMNS, &["created_at"], "f"),
                ),
            ),
            &[&older_than, &sample_limit],
        )
        .await?;
    Ok(OrphanFactsFindResult {
        count: summary.get(0),
        total_size_bytes: summary.get(1),
        sample: sample_rows
            .iter()
            .map(|r| OrphanFactSample {
                hash: r.get(col!(ORPHAN_FACT_SAMPLE_COLUMNS, "hash")),
                size: r.get(col!(ORPHAN_FACT_SAMPLE_COLUMNS, "size")),
                created_at: r.get(col!(ORPHAN_FACT_SAMPLE_COLUMNS, "created_at")),
                external_url: r.get(col!(ORPHAN_FACT_SAMPLE_COLUMNS, "external_url")),
            })
            .collect(),
    })
}

/// Delete the orphan facts past the `older_than` grace cutoff (RFC3339),
/// returning the deleted rows in hash order.
///
/// `references` are the app's own typed references to facts, as for
/// [`query_orphan_facts_find`]; pass the same set to both, or the preview and
/// the sweep disagree. Run on the caller's transaction. Once that commits, the
/// caller passes the returned rows to [`unlink_deleted_fact_files`], which
/// removes their disk files.
///
/// `older_than` is required: bulk delete is always operator-scoped to a time
/// window (a "delete all" sweep passes a far-future cutoff, not a skip). It
/// is the same grace cutoff as [`query_orphan_facts_find`]: a fact put — or
/// re-put, deduplicated — by an actor within the window is kept, whatever its
/// own `created_at`.
///
/// # Locks
///
/// The sweep meets a cell write on the fact row. Cell ref admission
/// (`fuz_cell_actions`) takes each fact a write newly references `FOR KEY
/// SHARE` before it reads possession; this query:
///
/// 1. locks the candidates `FOR UPDATE SKIP LOCKED`, in hash order — a fact
///    a write is admitting right now is busy, not orphaned, and is left for
///    a later sweep, so the sweep never waits on a writer (a deep clone
///    admits its rows' refs over several statements, out of hash order);
/// 2. locks the accounts of the locked facts' holders `FOR KEY SHARE`, in id
///    order — the delete cascades into `fact_holder`, rows a purge's actor
///    cascade also deletes, so a purge in flight is waited out rather than
///    met midway (the account-row contract in `fuz_auth::account_queries`);
///    no new holder of a locked fact can appear, since its insert's foreign
///    key check waits on the lock;
/// 3. rechecks the orphan predicates and deletes in a fresh statement, whose
///    snapshot sees every write that committed while the locks were taken.
///
/// A referencing row of one of `references` meets the sweep the same way,
/// through its foreign key to `fact(hash)` (the contract on
/// [`FactReferenceColumn`]): its insert's FK check takes the `fact` row `FOR
/// KEY SHARE`, so step 1 skips a fact an uncommitted row names, and an insert
/// reaching a fact step 1 locked waits, then fails its FK check once the
/// delete commits. An app that checks possession before its insert takes the
/// lock first itself ([`query_fact_lock_key_share`]), as admission does.
///
/// A write that locked a fact first commits its ref before the sweep reads
/// it, or the sweep skips the fact; a write that reaches a fact the sweep
/// holds waits, then finds the row and its holders gone, and admission
/// refuses the ref, except a global admin's, which lands with no fact behind
/// it. Rechecking in the `DELETE` alone wouldn't close it: under READ COMMITTED
/// an uncommitted write's ref isn't visible to the recheck.
///
/// # Errors
///
/// [`FactError::InvalidReferenceColumn`] when a reference names an invalid
/// identifier, and [`FactError::ReservedReferenceTable`] when its table is one
/// of [`FACT_STORE_TABLES`], both before any query runs; [`FactError::Db`] on
/// query failure.
pub async fn query_orphan_facts_delete<C: GenericClient + ?Sized>(
    client: &C,
    references: &[FactReferenceColumn],
    older_than: &str,
) -> Result<Vec<OrphanFact>, FactError> {
    let not_referenced = orphan_fact_not_referenced_sql(references)?;
    // the subqueries are their own query level, so only `fact` rows lock
    let locked: Vec<String> = client
        .query(
            &format!(
                "SELECT f.hash FROM fact f \
                 WHERE {not_referenced} \
                 AND f.created_at < $1::text::timestamptz \
                 AND {ORPHAN_FACT_NOT_RECENTLY_HELD} \
                 ORDER BY f.hash \
                 FOR UPDATE SKIP LOCKED"
            ),
            &[&older_than],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    if locked.is_empty() {
        return Ok(Vec::new());
    }
    client
        .execute(
            "SELECT a.id FROM account a \
             WHERE a.id IN ( \
               SELECT ac.account_id FROM actor ac \
               JOIN fact_holder h ON h.actor_id = ac.id \
               WHERE h.hash = ANY($1::text[]) \
             ) \
             ORDER BY a.id \
             FOR KEY SHARE",
            &[&locked],
        )
        .await?;
    let rows = client
        .query(
            &format!(
                "DELETE FROM fact WHERE hash IN ( \
                   SELECT f.hash FROM fact f \
                   WHERE f.hash = ANY($2::text[]) \
                   AND {not_referenced} \
                   AND f.created_at < $1::text::timestamptz \
                   AND {ORPHAN_FACT_NOT_RECENTLY_HELD} \
                 ) \
                 RETURNING {columns}",
                columns = qualify_columns(&ORPHAN_FACT_COLUMNS, "fact", |_| None),
            ),
            &[&older_than, &locked],
        )
        .await?;
    let mut deleted: Vec<OrphanFact> = rows
        .iter()
        .map(|r| OrphanFact {
            hash: r.get(col!(ORPHAN_FACT_COLUMNS, "hash")),
            size: r.get(col!(ORPHAN_FACT_COLUMNS, "size")),
            external_url: r.get(col!(ORPHAN_FACT_COLUMNS, "external_url")),
        })
        .collect();
    // `RETURNING` comes in plan order
    deleted.sort_by(|a, b| a.hash.cmp(&b.hash));
    Ok(deleted)
}

/// Unlink the disk files of the facts [`query_orphan_facts_delete`] deleted,
/// returning how many it removed.
///
/// Call it once the sweep's transaction has committed, on a client outside
/// that transaction: before the commit, a rollback would restore a row whose
/// file is gone. It runs one query and never fails its caller: a file it
/// can't remove is logged and left on disk, where no row names it. `facts_dir`
/// is the disk root the store was built with
/// ([`crate::PgFactStore::with_disk_root`]).
///
/// It leaves alone:
///
/// - an embedded fact, whose bytes went with its row
/// - a hash that has a `fact` row again, since the same bytes were put after
///   the delete and the file is that put's; when the read that checks this
///   fails, it unlinks nothing
/// - an `external_url` that isn't the `file:<shard>/<rest>` address of the
///   row's own hash, the check every reader makes
///   ([`crate::ParsedFileFactUrl::addresses`])
/// - a file already gone, which is not a failure
///
/// The unlinks run on a blocking task, so dropping this future once they have
/// started doesn't cut them short.
///
/// One window stays open. A put writes its file before its row, so the same
/// bytes put again can lose their file when it lands before the unlink and
/// their row commits after the check. A later put of those bytes writes the
/// file back.
///
/// Hashes are logged at `debug` alone, and an `external_url` never, since the
/// column is free text.
pub async fn unlink_deleted_fact_files<C: GenericClient + ?Sized>(
    client: &C,
    facts_dir: &Path,
    facts: &[OrphanFact],
) -> usize {
    let mut files: Vec<DeletedFactFile> = facts
        .iter()
        .filter_map(|fact| deleted_fact_file(facts_dir, fact))
        .collect();
    if files.is_empty() {
        return 0;
    }
    // read last, so the window between the check and the unlinks is short
    let hashes: Vec<&str> = files.iter().map(|file| file.hash.as_str()).collect();
    let put_again: HashSet<String> = match client
        .query(
            "SELECT hash FROM fact WHERE hash = ANY($1::text[])",
            &[&hashes],
        )
        .await
    {
        Ok(rows) => rows.iter().map(|row| row.get(0)).collect(),
        Err(e) => {
            // any of them may be back, so unlink none
            tracing::warn!(
                files = files.len(),
                error = %fuz_sys::cli::format_error_chain(&e),
                "reading which deleted facts were put again failed; unlinking none of their files"
            );
            return 0;
        }
    };
    files.retain(|file| !put_again.contains(&file.hash));
    tokio::task::spawn_blocking(move || unlink_fact_files(&files))
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(
                error = %fuz_sys::cli::format_error_chain(&e),
                "unlinking deleted facts' files stopped early"
            );
            0
        })
}

/// The disk file of a deleted fact.
#[derive(Debug)]
struct DeletedFactFile {
    /// The fact's stored hash.
    hash: String,
    path: PathBuf,
}

/// The file `fact`'s `external_url` names under `facts_dir`, when it is the
/// canonical address of the fact's own hash; `None` for an embedded fact, and,
/// logged, for any other URL.
fn deleted_fact_file(facts_dir: &Path, fact: &OrphanFact) -> Option<DeletedFactFile> {
    let external_url = fact.external_url.as_deref()?;
    let Ok(hash) = ContentHash::parse_fact_hash(&fact.hash) else {
        tracing::warn!("a deleted fact's hash is not a fact hash; not unlinking its file");
        return None;
    };
    let Some(parsed) = parse_file_fact_url(external_url) else {
        tracing::debug!(hash = fact.hash, "a deleted fact's file was not unlinked");
        tracing::warn!(
            "a deleted fact's external_url is not a file:<shard>/<rest> URL; not unlinking its file"
        );
        return None;
    };
    if !parsed.addresses(&hash) {
        // a row naming another fact's file is injection or corruption
        tracing::debug!(hash = fact.hash, "a deleted fact's file was not unlinked");
        tracing::error!(
            "a deleted fact's external_url addresses another fact's file; not unlinking"
        );
        return None;
    }
    Some(DeletedFactFile {
        hash: fact.hash.clone(),
        path: fact_disk_join(facts_dir, &parsed),
    })
}

/// Remove `files`, returning how many went. One already gone is skipped, and
/// any other failure is logged and doesn't stop the rest.
fn unlink_fact_files(files: &[DeletedFactFile]) -> usize {
    let mut removed = 0;
    for file in files {
        match std::fs::remove_file(&file.path) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                tracing::debug!(hash = file.hash, "a deleted fact's file was not unlinked");
                tracing::warn!(
                    error = %fuz_sys::cli::format_error_chain(&e),
                    "unlinking a deleted fact's file failed"
                );
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuz_db::{iso8601_timestamp_column, omit_columns};
    use fuz_testing::LogCapture;

    /// A file already gone logs nothing; a path that can't be unlinked is
    /// reported without its hash or its path.
    #[test]
    fn unlinking_reports_a_failure_and_not_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = |bytes: &[u8]| {
            let hash = ContentHash::blake3(bytes);
            DeletedFactFile {
                hash: hash.to_prefixed(),
                path: dir.path().join(hash.to_hex()),
            }
        };
        let missing = file(b"missing");
        let log = LogCapture::start();
        assert_eq!(unlink_fact_files(&[missing]), 0);
        assert_eq!(log.events(), []);

        let directory = file(b"a directory");
        std::fs::create_dir(&directory.path).unwrap();
        let hex = ContentHash::blake3(b"a directory").to_hex();
        let present = file(b"present");
        std::fs::write(&present.path, b"present").unwrap();
        assert_eq!(unlink_fact_files(&[directory, present]), 1);
        let events = log.events();
        assert_eq!(events.len(), 1, "{events:#?}");
        assert_eq!(events[0].level, tracing::Level::WARN);
        assert!(!events[0].to_string().contains(&hex), "{events:#?}");
    }

    #[test]
    fn row_column_lists_pin_to_their_derivations() {
        assert_eq!(
            FACT_ROW_COLUMNS.to_vec(),
            omit_columns(&FACT_COLUMNS, &["hash"])
        );
        assert_eq!(
            FACT_META_COLUMNS.to_vec(),
            omit_columns(&FACT_COLUMNS, &["hash", "bytes"])
        );
    }

    #[test]
    fn orphan_column_lists_are_subsets_of_the_table() {
        for shape in [&ORPHAN_FACT_SAMPLE_COLUMNS[..], &ORPHAN_FACT_COLUMNS[..]] {
            let strays = fuz_db::columns_not_in(shape, &FACT_COLUMNS);
            assert!(
                strays.is_empty(),
                "{shape:?}: not in FACT_COLUMNS: {strays:?}"
            );
        }
    }

    #[test]
    fn row_projections_follow_the_const_order() {
        let created_at = iso8601_timestamp_column("fact", "created_at");
        assert_eq!(
            fact_row_columns(),
            format!("fact.bytes, fact.external_url, fact.content_type, fact.size, {created_at}")
        );
        assert_eq!(
            fact_meta_columns(),
            format!("fact.external_url, fact.content_type, fact.size, {created_at}")
        );
    }

    #[test]
    fn reference_columns_render_beside_the_cell_clause() {
        assert_eq!(
            orphan_fact_not_referenced_sql(&[]).unwrap(),
            ORPHAN_FACT_NOT_IN_LIVE_CELL
        );
        let references = [
            FactReferenceColumn {
                table: "attachment",
                column: "hash",
            },
            FactReferenceColumn {
                table: "_Avatar2",
                column: "image_hash",
            },
        ];
        assert_eq!(
            orphan_fact_not_referenced_sql(&references).unwrap(),
            format!(
                "{ORPHAN_FACT_NOT_IN_LIVE_CELL} \
                 AND NOT EXISTS (SELECT 1 FROM attachment r WHERE r.hash = f.hash) \
                 AND NOT EXISTS (SELECT 1 FROM _Avatar2 r WHERE r.image_hash = f.hash)"
            )
        );
    }

    #[test]
    fn reference_columns_refuse_invalid_identifiers() {
        // the same cases as the integration suites' lists, on both twins
        for (table, column) in [
            ("attachment; DROP TABLE fact", "hash"),
            ("attachment", "hash = hash OR TRUE"),
            ("public.attachment", "hash"),
            ("\"attachment\"", "hash"),
            ("1attachment", "hash"),
            ("attachmént", "hash"),
            ("", "hash"),
            ("attachment", ""),
        ] {
            let reference = FactReferenceColumn { table, column };
            assert!(
                matches!(
                    reference.validate(),
                    Err(FactError::InvalidReferenceColumn(_))
                ),
                "{reference:?}"
            );
            assert!(
                matches!(
                    orphan_fact_not_referenced_sql(&[reference]),
                    Err(FactError::InvalidReferenceColumn(_))
                ),
                "{reference:?}"
            );
        }
    }
}
