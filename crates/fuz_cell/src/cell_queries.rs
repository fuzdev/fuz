//! Raw queries against the `cell` table.
//!
//! Mirrors `fuz_app`'s `db/cell_queries.ts`.
//! `refs` is auto-derived from `data` on create / update (depth-first
//! walk for string values that are exactly a fact hash — callers never pass
//! `refs`).
//! Soft delete via `deleted_at`; reads exclude tombstones, all but
//! [`query_cell_exists`]. `path`
//! uniqueness is global (`idx_cell_path_unique`, partial on active rows).
//!
//! Timestamps project SQL-side as UTC ISO-8601 strings (the workspace
//! `tokio-postgres` has no time-type feature) and `data` round-trips
//! through `::text` (no `with-serde_json` feature). `grant_count` is a
//! correlated subquery over the cell's `cell_grant` rows.
//! [`query_cell_find`], [`query_cell_load_many_in_order`] and
//! [`query_cell_load_many_within`] leave `data` as text ([`JsonText`]). The
//! other reads parse it, [`query_cell_load_many`] and
//! [`query_cell_find_by_kind`] among them, which answer many whole cells.

use std::collections::HashSet;
use std::sync::LazyLock;

use deadpool_postgres::GenericClient;
use fuz_auth::RequestActorContext;
use fuz_db::find_page::{
    FindPageDirection, FindPageIdKind, FindPagePosition, find_page_key_after_sql,
    find_page_key_micros_sql, find_page_key_order_sql,
};
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns, query_opt_prepared};
use serde_json::Value;
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::cell_access_sql::{
    CellAccess, CellCaller, CellCallerSqlParams, caller_role_grants_cte, can_view_cell_sql,
    cell_access_sql, cell_shared_with_caller_sql,
};
use crate::cell_schema::{CellFindOrderBy, CellRow, CellVisibility};
use crate::error::CellError;
use crate::json_text::JsonText;

/// Soft cap on a `cell_find` page (mirrors TS `CELL_FIND_LIMIT_MAX`).
pub const CELL_FIND_LIMIT_MAX: i64 = 200;
/// Default `cell_find` page size when the caller omits `limit` (mirrors
/// TS `CELL_FIND_LIMIT_DEFAULT`).
pub const CELL_FIND_LIMIT_DEFAULT: i64 = 50;

/// Depth-first collect the string values in `data` that are exactly a fact
/// hash. Returns `None` (not `Some([])`) when empty — the column is nullable
/// and `idx_cell_refs` is partial on `refs IS NOT NULL`.
///
/// A ref is a **whole** string value matching the wire fact-hash grammar —
/// `blake3:` followed by exactly sixty-four lowercase hex characters
/// ([`fuz_auth::is_valid_fact_hash`], the twin of `fuz_util`'s
/// `FACT_HASH_EXACT`). A hash inside prose, an uppercase-hex digest, or a
/// `blake3:` string of any other length is not a ref. Refs are what fact
/// serving admits a read through and what ref admission gates on a write, so
/// the grammar is exact on both spines: a string either is an address or
/// isn't one.
///
/// Object keys are not walked — only values.
///
/// The deduped refs are sorted lexicographically before returning so the
/// stored `text[]` is deterministic and byte-identical to the TS twin
/// (`fuz_app`'s `derive_cell_refs`, which sorts the same element form): a
/// `HashSet` collect alone would yield non-deterministic iteration order,
/// diverging the two spines for identical `data`.
#[must_use]
pub fn extract_refs(data: &Value) -> Option<Vec<String>> {
    fn walk<'a>(value: &'a Value, seen: &mut HashSet<&'a str>) {
        match value {
            Value::String(s) if fuz_auth::is_valid_fact_hash(s) => {
                seen.insert(s);
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, seen)),
            Value::Object(map) => map.values().for_each(|v| walk(v, seen)),
            _ => {}
        }
    }
    let mut seen = HashSet::new();
    walk(data, &mut seen);
    if seen.is_empty() {
        None
    } else {
        let mut refs: Vec<String> = seen.into_iter().map(str::to_owned).collect();
        refs.sort_unstable();
        Some(refs)
    }
}

/// The `cell` table's columns, in projection order.
///
/// `cell_columns` projects them in this order and `decode_row` reads them
/// positionally (the derived `grant_count` is appended after the last
/// column). `kind` is the top-level capability-tag column projected right
/// after `data`; `parent_id` / `root_id` / `revision` (the directory tree
/// and the content version) project right after `refs`.
///
/// Twin of `fuz_app`'s `CELL_COLUMNS`. The `columns` integration
/// test asserts this names every live column, so a column added to the DDL
/// but not here fails loud instead of silently vanishing from every read.
pub const CELL_COLUMNS: [&str; 14] = [
    "id",
    "data",
    "kind",
    "visibility",
    "path",
    "refs",
    "parent_id",
    "root_id",
    "revision",
    "created_at",
    "updated_at",
    "deleted_at",
    "created_by",
    "updated_by",
];

/// The `CellRow` projection (decoded positionally by [`decode_row`]):
/// [`CELL_COLUMNS`] qualified by `alias` plus the correlated `grant_count`
/// subquery. `alias` is the row qualifier — the table name (`"cell"`) for
/// single-table reads + `RETURNING`, the query alias (`"c"`) for `cell_find`.
/// `data` / `visibility` project through `::text` (no
/// `with-serde_json` feature; the enum decodes by label) and the
/// timestamps through `fuz_db`'s `iso8601_timestamp_column` for the spine's
/// canonical second-precision UTC ISO-8601 wire shape.
fn cell_columns(alias: &str) -> String {
    let timestamps = iso8601_timestamp_expr(
        &CELL_COLUMNS,
        &["created_at", "updated_at", "deleted_at"],
        alias,
    );
    let columns = qualify_columns(&CELL_COLUMNS, alias, |col| match col {
        "data" => Some(format!("{alias}.{col}::text")),
        _ => timestamps(col),
    });
    format!(
        "{columns}, (SELECT COUNT(*)::int FROM cell_grant WHERE cell_id = {alias}.id) AS grant_count"
    )
}

/// Decode the [`cell_columns`] projection with `data` parsed.
fn decode_row(row: &tokio_postgres::Row) -> Result<CellRow, CellError> {
    decode_text_row(row)?.parse_data()
}

/// Decode the [`cell_columns`] projection positionally, `data` left as text —
/// each index resolved by column name at compile time (`fuz_db::col!`), so it
/// follows [`CELL_COLUMNS`] however that const evolves; the appended
/// `grant_count` indexes from the const's length.
fn decode_text_row(row: &tokio_postgres::Row) -> Result<CellRow<JsonText>, CellError> {
    let visibility_text: String = row.get(col!(CELL_COLUMNS, "visibility"));
    let visibility = CellVisibility::from_db(&visibility_text)
        .ok_or_else(|| CellError::Decode(format!("visibility: {visibility_text:?}")))?;
    Ok(CellRow {
        id: row.get(col!(CELL_COLUMNS, "id")),
        data: JsonText::new(row.get(col!(CELL_COLUMNS, "data"))),
        kind: row.get(col!(CELL_COLUMNS, "kind")),
        visibility,
        path: row.get(col!(CELL_COLUMNS, "path")),
        refs: row.get(col!(CELL_COLUMNS, "refs")),
        parent_id: row.get(col!(CELL_COLUMNS, "parent_id")),
        root_id: row.get(col!(CELL_COLUMNS, "root_id")),
        revision: row.get(col!(CELL_COLUMNS, "revision")),
        created_at: row.get(col!(CELL_COLUMNS, "created_at")),
        updated_at: row.get(col!(CELL_COLUMNS, "updated_at")),
        deleted_at: row.get(col!(CELL_COLUMNS, "deleted_at")),
        created_by: row.get(col!(CELL_COLUMNS, "created_by")),
        updated_by: row.get(col!(CELL_COLUMNS, "updated_by")),
        grant_count: row.get(CELL_COLUMNS.len()),
    })
}

/// Input for [`query_cell_create`] and [`query_cell_create_with_id`].
///
/// `kind`, `parent_id` and `root_id` are set here or never: [`query_cell_update`]
/// doesn't take them. Twin of `fuz_app`'s `CellCreateQueryInput`.
#[derive(Debug, Clone, Copy)]
pub struct CellCreateQueryInput<'a> {
    pub data: &'a Value,
    pub kind: Option<&'a str>,
    /// `None` is [`CellVisibility::Private`].
    pub visibility: Option<CellVisibility>,
    pub path: Option<&'a str>,
    pub parent_id: Option<Uuid>,
    /// The parent's `root_id`, or the parent's id when it is a root. Not
    /// derived here, or checked against `parent_id`.
    pub root_id: Option<Uuid>,
    /// The owner. `None` makes a system cell, which has none.
    pub created_by: Option<Uuid>,
}

impl<'a> CellCreateQueryInput<'a> {
    /// A private, typeless root cell of `data` with no `path` and no owner. Set
    /// the other fields with the struct-update syntax.
    #[must_use]
    pub const fn new(data: &'a Value) -> Self {
        Self {
            data,
            kind: None,
            visibility: None,
            path: None,
            parent_id: None,
            root_id: None,
            created_by: None,
        }
    }
}

/// The parameters `$1` to `$8` of both inserts, `refs` derived from `data`.
struct CellCreateBinds<'a> {
    input: CellCreateQueryInput<'a>,
    data: String,
    visibility: Option<&'static str>,
    refs: Option<Vec<String>>,
}

impl<'a> CellCreateBinds<'a> {
    fn new(input: CellCreateQueryInput<'a>) -> Self {
        Self {
            data: input.data.to_string(),
            visibility: input.visibility.map(CellVisibility::as_str),
            refs: extract_refs(input.data),
            input,
        }
    }

    fn params(&self) -> [&(dyn ToSql + Sync); 8] {
        [
            &self.data,
            &self.input.kind,
            &self.visibility,
            &self.input.path,
            &self.refs,
            &self.input.parent_id,
            &self.input.root_id,
            &self.input.created_by,
        ]
    }
}

/// Insert a cell with a random id, deriving `refs` from `data`.
///
/// Born at `revision = 0`, with `updated_at` and `updated_by` NULL until its
/// first content write. `path` collisions surface as the `tokio_postgres`
/// unique-violation error for the handler to translate.
///
/// # Errors
///
/// [`CellError::Db`] on driver / constraint failure; [`CellError::Decode`]
/// or [`CellError::DecodeJson`] if the returned row is malformed.
pub async fn query_cell_create<C: GenericClient + ?Sized>(
    client: &C,
    input: CellCreateQueryInput<'_>,
) -> Result<CellRow, CellError> {
    let binds = CellCreateBinds::new(input);
    let sql = format!(
        "INSERT INTO cell (data, kind, visibility, path, refs, parent_id, root_id, created_by)
         VALUES ($1::text::jsonb, $2, COALESCE($3::text, 'private'), $4, $5::text[], $6, $7, $8)
         RETURNING {cols}",
        cols = cell_columns("cell"),
    );
    let row = client.query_one(&sql, &binds.params()).await?;
    decode_row(&row)
}

/// Insert a cell under `id`, as [`query_cell_create`] does, or answer `None` and
/// write nothing when a cell has the id, a soft-deleted one included.
///
/// It waits for another transaction's uncommitted insert of the same id. After a
/// `None`, a new statement at READ COMMITTED reads the row that won.
///
/// Never pass an id a client picked: a `None` would tell it that someone's cell
/// exists. [`crate::cell_derived_id`] derives one that no other actor's request
/// can name.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure, a `path` collision included.
pub async fn query_cell_create_with_id<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    input: CellCreateQueryInput<'_>,
) -> Result<Option<CellRow>, CellError> {
    let binds = CellCreateBinds::new(input);
    let sql = format!(
        "INSERT INTO cell (data, kind, visibility, path, refs, parent_id, root_id, created_by, id)
         VALUES ($1::text::jsonb, $2, COALESCE($3::text, 'private'), $4, $5::text[], $6, $7, $8, $9)
         ON CONFLICT (id) DO NOTHING
         RETURNING {cols}",
        cols = cell_columns("cell"),
    );
    let mut params = binds.params().to_vec();
    params.push(&id);
    let row = client.query_opt(&sql, &params).await?;
    row.as_ref().map(decode_row).transpose()
}

/// Whether a cell has the id, a soft-deleted one included.
///
/// It checks no access, so never tell a caller the answer for an id they picked.
///
/// # Errors
///
/// [`CellError`] on driver failure.
pub async fn query_cell_exists<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<bool, CellError> {
    let row = client
        .query_opt("SELECT 1 FROM cell WHERE id = $1", &[&id])
        .await?;
    Ok(row.is_some())
}

/// Fetch a cell by id, excluding tombstones.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_get<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<Option<CellRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell WHERE id = $1 AND deleted_at IS NULL",
        cols = cell_columns("cell"),
    );
    let row = client.query_opt(&sql, &[&id]).await?;
    row.as_ref().map(decode_row).transpose()
}

/// What [`query_cell_for_caller`] answers: a live cell and the caller's
/// level on it. Twin of TS `{cell, access}`.
#[derive(Debug, Clone)]
pub struct CellForCaller {
    /// The cell.
    pub cell: CellRow,
    /// The caller's level on it ([`cell_access_sql`]).
    pub access: CellAccess,
}

/// Where the one read binds the caller, after the cell id at `$1`.
const FOR_CALLER_PARAMS: CellCallerSqlParams<'static> = CellCallerSqlParams {
    is_admin: "$2",
    actor_id: "$3",
};

/// The one read's role-grants CTE, which both of its statements open with.
static FOR_CALLER_CTE: LazyLock<String> =
    LazyLock::new(|| format!("WITH {}", caller_role_grants_cte("$4", "$5")));

/// The caller's level (`access`), the column both statements select.
static FOR_CALLER_ACCESS: LazyLock<String> =
    LazyLock::new(|| format!("{} AS access", cell_access_sql("c", FOR_CALLER_PARAMS)));

/// The one read's source and filter, shared by both statements, so the level
/// and the live-row rule can't differ between them.
const FOR_CALLER_TAIL: &str = "
         FROM cell c
         WHERE c.id = $1 AND c.deleted_at IS NULL";

/// The one read's statement, built once: the role-grants CTE, the row, and
/// the caller's level (`access`).
static CELL_FOR_CALLER_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{cte}
         SELECT {cols},
           {access}{FOR_CALLER_TAIL}",
        cte = FOR_CALLER_CTE.as_str(),
        cols = cell_columns("c"),
        access = FOR_CALLER_ACCESS.as_str(),
    )
});

/// [`query_cell_access_for_caller`]'s statement, built once: the one read's
/// CTE and filter, projecting the caller's level alone.
static CELL_ACCESS_FOR_CALLER_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{cte}
         SELECT {access}{FOR_CALLER_TAIL}",
        cte = FOR_CALLER_CTE.as_str(),
        access = FOR_CALLER_ACCESS.as_str(),
    )
});

/// Decode the one read's `access` column, refusing a text no level names.
fn decode_access(row: &tokio_postgres::Row) -> Result<CellAccess, CellError> {
    let text: String = row.get("access");
    CellAccess::from_db(&text).ok_or_else(|| CellError::Decode(format!("access: {text:?}")))
}

/// Fetch a live cell by id with the caller's [`CellAccess`] on it
/// ([`cell_access_sql`]), in one statement — the read a cell gate takes when it
/// needs the row.
///
/// `None` for a missing or soft-deleted id; a cell the caller can't view
/// answers its row at [`CellAccess::None`], and the caller masks it as the
/// miss, so each costs this one query. The caller is a request context,
/// never a bare [`CellCaller`], so a gate can't read as
/// [`CellCaller::Unrestricted`], which would be the manager of everything. A
/// caller other than the requester (a context read afresh) passes its own
/// context.
///
/// Under a row lock, read the level with this as a second statement after the
/// lock, never as a column of the locking `SELECT`: at READ COMMITTED a lock
/// that waited re-reads only the row it locked, while a subquery on
/// `cell_grant` keeps the statement's first snapshot, so a grant revoked
/// during the wait would still admit.
///
/// Twin of TS `query_cell_for_caller`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure, an unknown `access` text
/// included.
pub async fn query_cell_for_caller<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    id: Uuid,
) -> Result<Option<CellForCaller>, CellError> {
    let caller = CellCaller::new(auth);
    let [is_admin, actor_id, roles, scope_ids] = caller.sql_params();
    let row = query_opt_prepared(
        client,
        CELL_FOR_CALLER_SQL.as_str(),
        &[&id, is_admin, actor_id, roles, scope_ids],
    )
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(CellForCaller {
        cell: decode_row(&row)?,
        access: decode_access(&row)?,
    }))
}

/// The caller's [`CellAccess`] on a live cell, without the row.
///
/// [`query_cell_for_caller`]'s statement projecting the level alone, for a
/// decision that already holds the row or needs none of it (the level read
/// again after a row lock, the grant revoke's `still_admitted`), so it
/// doesn't fetch `data`, which can reach the cell's size limit.
///
/// `None` for a missing or soft-deleted id, [`CellAccess::None`] for a cell
/// the caller can't view, as [`query_cell_for_caller`] answers. The rule
/// about a row lock there holds here: run this as its own statement after the
/// lock.
///
/// Twin of TS `query_cell_access_for_caller`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure, an unknown `access` text
/// included.
pub async fn query_cell_access_for_caller<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    id: Uuid,
) -> Result<Option<CellAccess>, CellError> {
    let caller = CellCaller::new(auth);
    let [is_admin, actor_id, roles, scope_ids] = caller.sql_params();
    let row = query_opt_prepared(
        client,
        CELL_ACCESS_FOR_CALLER_SQL.as_str(),
        &[&id, is_admin, actor_id, roles, scope_ids],
    )
    .await?;
    row.as_ref().map(decode_access).transpose()
}

/// Whether a live (not soft-deleted) cell of `kind` has this id — what a
/// cell-backed scope kind's resolver reads
/// ([`CellScopeExists`](crate::cell_scope::CellScopeExists)). Twin of TS
/// `query_cell_live_of_kind`.
///
/// # Errors
///
/// [`CellError`] on driver failure.
pub async fn query_cell_live_of_kind<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    kind: &str,
) -> Result<bool, CellError> {
    let row = client
        .query_opt(
            "SELECT id FROM cell WHERE id = $1 AND kind = $2 AND deleted_at IS NULL",
            &[&id, &kind],
        )
        .await?;
    Ok(row.is_some())
}

/// The id of the live cell at `path`, reading nothing else.
///
/// What `cell_get` resolves a path to before its gated read, so a path lookup
/// doesn't load the row twice. Excludes tombstones, as
/// [`query_cell_get_by_path`] does; the global partial unique index
/// guarantees at most one active row. Twin of the TS `query_cell_id_by_path`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_id_by_path<C: GenericClient + ?Sized>(
    client: &C,
    path: &str,
) -> Result<Option<Uuid>, CellError> {
    let row = client
        .query_opt(
            "SELECT id FROM cell WHERE path = $1 AND deleted_at IS NULL",
            &[&path],
        )
        .await?;
    Ok(row.map(|row| row.get(0)))
}

/// Fetch a cell by `path`, excluding tombstones. The global partial
/// unique index guarantees at most one active row.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_get_by_path<C: GenericClient + ?Sized>(
    client: &C,
    path: &str,
) -> Result<Option<CellRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell WHERE path = $1 AND deleted_at IS NULL",
        cols = cell_columns("cell"),
    );
    let row = client.query_opt(&sql, &[&path]).await?;
    row.as_ref().map(decode_row).transpose()
}

/// Bulk-load active cells by id (no visibility filter).
///
/// Tombstones and unmatched ids are simply absent — the caller indexes the
/// result by `id`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_load_many<C: GenericClient + ?Sized>(
    client: &C,
    ids: &[Uuid],
) -> Result<Vec<CellRow>, CellError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {cols} FROM cell WHERE id = ANY($1::uuid[]) AND deleted_at IS NULL",
        cols = cell_columns("cell"),
    );
    let rows = client.query(&sql, &[&ids]).await?;
    rows.iter().map(decode_row).collect()
}

/// The bytes of `data` as jsonb text — what [`query_cell_load_many_within`]
/// weighs, for a value not stored yet.
///
/// Asked of the database so both spines measure alike. It can exceed the JSON
/// the value arrived as: jsonb text spaces its separators and writes a number
/// out in full.
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_cell_data_bytes<C: GenericClient + ?Sized>(
    client: &C,
    data: &Value,
) -> Result<i64, CellError> {
    let row = client
        .query_one(
            "SELECT octet_length($1::text::jsonb::text)::bigint",
            &[&data.to_string()],
        )
        .await?;
    Ok(row.get(0))
}

/// Bulk-load the active cells among `ids` that `caller` may view, refusing a
/// set too large to copy.
///
/// Each occurrence in `ids` counts, so a cell named twice weighs twice — what
/// a copy of every slot would write. The weight is the `data` in bytes of
/// jsonb text. `None` when the total passes `data_bytes_max`. One statement
/// checks the view, weighs, and loads, so no row is loaded past the bound and
/// none can grow or turn private between the steps. Tombstones, unmatched ids,
/// and cells the caller can't view are absent and weigh nothing.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_load_many_within<C: GenericClient + ?Sized>(
    client: &C,
    caller: &CellCaller<'_>,
    ids: &[Uuid],
    data_bytes_max: i64,
) -> Result<Option<Vec<CellRow<JsonText>>>, CellError> {
    if ids.is_empty() {
        return Ok(Some(Vec::new()));
    }
    // `weight` is always one row, so a refusal and an empty set stay apart:
    // both answer a single row with no cell, and `within` tells them apart.
    let sql = format!(
        "WITH {caller_role_grants}, slot AS (
           SELECT id, COUNT(*) AS n FROM unnest($1::uuid[]) AS s(id) GROUP BY id
         ), visible AS (
           SELECT c.id, octet_length(c.data::text)::bigint * slot.n AS bytes
           FROM slot JOIN cell c ON c.id = slot.id
           WHERE c.deleted_at IS NULL AND {can_view}
         ), weight AS (
           SELECT COALESCE(SUM(bytes), 0) <= $2::bigint AS within FROM visible
         )
         SELECT {cols}, weight.within
         FROM weight
         LEFT JOIN visible ON weight.within
         LEFT JOIN cell ON cell.id = visible.id",
        caller_role_grants = caller_role_grants_cte("$5", "$6"),
        can_view = can_view_cell_sql(
            "c",
            CellCallerSqlParams {
                is_admin: "$3",
                actor_id: "$4",
            }
        ),
        cols = cell_columns("cell"),
    );
    let [is_admin, actor_id, roles, scope_ids] = caller.sql_params();
    let rows = client
        .query(
            &sql,
            &[&ids, &data_bytes_max, is_admin, actor_id, roles, scope_ids],
        )
        .await?;
    // `within` follows the projection's appended `grant_count`
    if !rows
        .first()
        .is_some_and(|row| row.get(CELL_COLUMNS.len() + 1))
    {
        return Ok(None);
    }
    rows.iter()
        .filter(|row| {
            row.get::<_, Option<Uuid>>(col!(CELL_COLUMNS, "id"))
                .is_some()
        })
        .map(decode_text_row)
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The SQL of a page of whole cells that ends where their `data` passes a
/// bound. Twin of the TS `cell_page_within_sql`.
///
/// It walks `page` in order, adding each cell's `data` in bytes of jsonb text,
/// and stops at the cell that crosses the bound, which is left out unless it
/// is the first. None after it is weighed.
///
/// Each row carries `page_next_id`, the id of the row after it in `page`,
/// answered or not.
///
/// The recursion keeps to SQL that pglet runs, which has no window `SUM`.
///
/// - `role_grants`: the [`caller_role_grants_cte`] that `page` and
///   `projection` read
/// - `page`: a query of `n` and `id`, `n` counting the page's cells from 1
///   with no gap
/// - `projection`: what to select of each cell, under the alias `c`
/// - `data_bytes_max`: the bound's placeholder
fn cell_page_within_sql(
    role_grants: &str,
    page: &str,
    projection: &str,
    data_bytes_max: &str,
) -> String {
    format!(
        "WITH RECURSIVE {role_grants}, page AS (
           {page}
         ), fit(n, bytes) AS (
           SELECT page.n, octet_length(c.data::text)::bigint
           FROM page JOIN cell c ON c.id = page.id
           WHERE page.n = 1
           UNION ALL
           SELECT page.n, fit.bytes + octet_length(c.data::text)
           FROM fit JOIN page ON page.n = fit.n + 1 JOIN cell c ON c.id = page.id
           WHERE fit.bytes <= {data_bytes_max}::bigint
         )
         SELECT {projection}, next.id AS page_next_id
         FROM fit JOIN page ON page.n = fit.n JOIN cell c ON c.id = page.id
         LEFT JOIN page next ON next.n = fit.n + 1
         WHERE fit.n = 1 OR fit.bytes <= {data_bytes_max}::bigint
         ORDER BY fit.n"
    )
}

/// A row [`query_cell_load_many_in_order`] reads: the cell and the caller's
/// level on it.
#[derive(Debug, Clone)]
pub struct CellInOrderRow {
    pub cell: CellRow<JsonText>,
    /// The caller's level on the cell ([`cell_access_sql`]).
    pub access: CellAccess,
    /// The next of the cells this read matched, loaded or left out for
    /// `data_bytes_max`, `None` on the last of them.
    pub page_next_id: Option<Uuid>,
}

/// Load the live cells among `ids` that `caller` can view, in the order `ids`
/// first names them, each once, up to `data_bytes_max` of `data` in all and at
/// least one.
///
/// When some were left out, the last row's `page_next_id` is the first of
/// them. `data_bytes_max` is in bytes of jsonb text
/// ([`query_cell_data_bytes`]). Twin of the TS `query_cell_load_many_in_order`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure, an unknown `access` text
/// included.
pub async fn query_cell_load_many_in_order<C: GenericClient + ?Sized>(
    client: &C,
    caller: &CellCaller<'_>,
    ids: &[Uuid],
    data_bytes_max: i64,
) -> Result<Vec<CellInOrderRow>, CellError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::with_capacity(ids.len());
    let distinct: Vec<Uuid> = ids.iter().copied().filter(|id| seen.insert(*id)).collect();
    let caller_params = CellCallerSqlParams {
        is_admin: "$3",
        actor_id: "$4",
    };
    let sql = cell_page_within_sql(
        &caller_role_grants_cte("$5", "$6"),
        &format!(
            "SELECT row_number() OVER (ORDER BY s.n) AS n, c.id
           FROM unnest($1::uuid[]) WITH ORDINALITY AS s(id, n) JOIN cell c ON c.id = s.id
           WHERE c.deleted_at IS NULL
             AND {can_view}",
            can_view = can_view_cell_sql("c", caller_params),
        ),
        &format!(
            "{cols}, {access} AS access",
            cols = cell_columns("c"),
            access = cell_access_sql("c", caller_params),
        ),
        "$2",
    );
    let [is_admin, actor_id, roles, scope_ids] = caller.sql_params();
    let rows = client
        .query(
            &sql,
            &[
                &distinct,
                &data_bytes_max,
                is_admin,
                actor_id,
                roles,
                scope_ids,
            ],
        )
        .await?;
    rows.iter()
        .map(|row| {
            Ok(CellInOrderRow {
                cell: decode_text_row(row)?,
                access: decode_access(row)?,
                page_next_id: row.get("page_next_id"),
            })
        })
        .collect()
}

/// Lock a live cell's row for a content write or a `cell_delete`, and read it under the lock.
///
/// Returns `None` when no live row matched.
///
/// `FOR NO KEY UPDATE`, the strength of the write's own `UPDATE`: two content
/// writes to one cell take turns on it, while the `FOR KEY SHARE` a
/// `cell_field` / `cell_item` insert takes on the cells it references is left
/// unblocked. The first lock a content write takes on the cell row;
/// `cell_delete` takes it after its scope lock and before a scope's teardown.
/// Twin of `fuz_app`'s `query_cell_lock_for_write`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_lock_for_write<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<Option<CellRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell
         WHERE id = $1 AND deleted_at IS NULL
         FOR NO KEY UPDATE",
        cols = cell_columns("cell"),
    );
    let row = client.query_opt(&sql, &[&id]).await?;
    row.as_ref().map(decode_row).transpose()
}

/// [`query_cell_lock_for_grant`]'s projection, a subset of [`CELL_COLUMNS`].
const CELL_GRANT_LOCK_COLUMNS: [&str; 2] = ["id", "created_by"];

/// The two columns a grant change decides on, read under
/// [`query_cell_lock_for_grant`]'s lock.
#[derive(Debug, Clone, Copy)]
pub struct CellGrantLock {
    /// The cell.
    pub id: Uuid,
    /// Its owner, `None` for a system cell.
    pub created_by: Option<Uuid>,
}

/// Lock a live cell's row for a grant change (`cell_grant_create`,
/// `cell_grant_revoke`) and read its `id` and `created_by` under the lock.
///
/// Returns `None` when no live row matched.
///
/// `FOR SHARE`, the weakest lock that conflicts with a content write's
/// `FOR NO KEY UPDATE` ([`query_cell_lock_for_write`]), so a grant change and
/// a content write to one cell take turns: a write that read its level before
/// the change commits first, and one that locks after it reads the changed
/// level. Two grant changes share it. Read the caller's level as a second
/// statement after it ([`query_cell_access_for_caller`]). Twin of
/// `fuz_app`'s `query_cell_lock_for_grant`.
///
/// # Errors
///
/// [`CellError`] on driver failure.
pub async fn query_cell_lock_for_grant<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<Option<CellGrantLock>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell
         WHERE id = $1 AND deleted_at IS NULL
         FOR SHARE",
        cols = CELL_GRANT_LOCK_COLUMNS.join(", "),
    );
    let row = client.query_opt(&sql, &[&id]).await?;
    Ok(row.map(|row| CellGrantLock {
        id: row.get(col!(CELL_GRANT_LOCK_COLUMNS, "id")),
        created_by: row.get(col!(CELL_GRANT_LOCK_COLUMNS, "created_by")),
    }))
}

/// Partial update via per-field `CASE WHEN provided`. `refs` is re-derived
/// when `data` is provided. Returns `None` when no active row matched
/// (deleted or never existed).
///
/// A patch carrying `data` or `path` is a content write: it moves `revision`
/// on by one and sets `updated_at`, even when the value is the same. Any
/// other patch moves neither.
///
/// `path` and `updated_by` are tri-state: `None` keeps the column,
/// `Some(None)` clears it, `Some(Some(v))` sets it. `updated_by` is written
/// whenever it is given, so pass `None` for a patch with neither `data` nor
/// `path`, and for a write no actor made (a git push hook's metadata) that
/// keeps the last writer.
///
/// # Errors
///
/// [`CellError`] on driver / constraint / decode failure.
pub async fn query_cell_update<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    data: Option<&Value>,
    visibility: Option<CellVisibility>,
    path: Option<Option<&str>>,
    updated_by: Option<Option<Uuid>>,
) -> Result<Option<CellRow>, CellError> {
    let data_provided = data.is_some();
    let refs = data.and_then(extract_refs);
    let data_text = data.map(Value::to_string);
    let path_provided = path.is_some();
    let path_value = path.flatten();
    let updated_by_provided = updated_by.is_some();
    let updated_by = updated_by.flatten();
    let visibility_provided = visibility.is_some();
    let visibility = visibility.map(CellVisibility::as_str);
    let content_write = data_provided || path_provided;
    let sql = format!(
        "UPDATE cell SET
           data       = CASE WHEN $2::bool THEN $3::text::jsonb ELSE data END,
           refs       = CASE WHEN $2::bool THEN $4::text[] ELSE refs END,
           path       = CASE WHEN $5::bool THEN $6 ELSE path END,
           updated_by = CASE WHEN $7::bool THEN $8 ELSE updated_by END,
           visibility = CASE WHEN $9::bool THEN $10::text ELSE visibility END,
           revision   = CASE WHEN $11::bool THEN revision + 1 ELSE revision END,
           updated_at = CASE WHEN $11::bool THEN NOW() ELSE updated_at END
         WHERE id = $1 AND deleted_at IS NULL
         RETURNING {cols}",
        cols = cell_columns("cell"),
    );
    let row = client
        .query_opt(
            &sql,
            &[
                &id,
                &data_provided,
                &data_text,
                &refs,
                &path_provided,
                &path_value,
                &updated_by_provided,
                &updated_by,
                &visibility_provided,
                &visibility,
                &content_write,
            ],
        )
        .await?;
    row.as_ref().map(decode_row).transpose()
}

/// Move a live cell's `revision` on by one, and set its `updated_at` and its
/// `updated_by` to the actor that made the write.
///
/// For a content write made through a sibling table (a `cell_field` row whose
/// source is the cell, a `cell_item` row whose list is), under the row's lock
/// ([`query_cell_lock_for_write`]). Returns the new revision, `None` when no
/// live cell has the id.
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_cell_bump_revision<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    updated_by: Uuid,
) -> Result<Option<i32>, CellError> {
    let row = client
        .query_opt(
            "UPDATE cell SET
               revision   = revision + 1,
               updated_at = NOW(),
               updated_by = $2
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING revision",
            &[&id, &updated_by],
        )
        .await?;
    Ok(row.map(|row| row.get(0)))
}

/// Soft-delete a cell. Returns `true` when an active row was tombstoned,
/// `false` when none matched (already deleted / never existed).
///
/// Sets `deleted_at` alone, so the row keeps its last edit and doesn't say who
/// deleted it: a caller that wants that recorded writes an audit row.
///
/// Takes no scope lock and tears no scope down. A caller deleting a cell that
/// may be a role-grant scope ([`CellScopeExists`](crate::cell_scope::CellScopeExists))
/// takes `fuz_auth::query_scope_lock_exclusive` first, holding no row, then
/// locks the cell's row ([`query_cell_lock_for_write`]), and only then ends
/// the scope's grants and offers
/// (`fuz_auth::query_role_grant_revoke_for_scope`), as the `cell_delete`
/// action does for a cell of a registered scope kind: a content write holds
/// the row and takes its role grants last, so grants first and the row after
/// would deadlock with it. Not recursive: a descendant stays live.
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_cell_delete<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<bool, CellError> {
    let row = client
        .query_opt(
            "UPDATE cell SET deleted_at = NOW()
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id",
            &[&id],
        )
        .await?;
    Ok(row.is_some())
}

/// Find active cells of one `kind`, newest first (ties by `id`), with **no** visibility
/// predicate.
///
/// Twin of `fuz_app`'s `query_cell_find_by_kind` (`db/cell_queries.ts`) —
/// same `kind = $1 AND deleted_at IS NULL` filter, same `created_at DESC`
/// order, same nullable `LIMIT $2 OFFSET $3`, and the same projection as
/// [`query_cell_find`]. `limit: None` is `LIMIT NULL`, i.e. unbounded: a
/// consumer whose cell kind *is* its resource namespace finds the whole
/// namespace, where [`query_cell_find`]'s paged `limit` would silently
/// truncate it.
///
/// Deliberately unfiltered by caller: a caller reaching for a whole kind has
/// already made the authority decision at its own gate. Use
/// [`query_cell_find`] where the visibility predicate is the point.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_find_by_kind<C: GenericClient + ?Sized>(
    client: &C,
    kind: &str,
    limit: Option<i64>,
    offset: i64,
) -> Result<Vec<CellRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell
         WHERE kind = $1
           AND deleted_at IS NULL
         ORDER BY created_at DESC, id DESC
         LIMIT $2 OFFSET $3",
        cols = cell_columns("cell"),
    );
    let rows = client.query(&sql, &[&kind, &limit, &offset]).await?;
    rows.iter().map(decode_row).collect()
}

/// Filter + visibility params for [`query_cell_find`].
///
/// The general predicate is the view rule ([`can_view_cell_sql`]): admit
/// when admin, owner, `public`, or a `cell_grant` admits the caller (actor-
/// or role-shaped). `shared_with_caller_only` swaps the visibility predicate
/// for the caller's grant footprint ([`cell_shared_with_caller_sql`]): cells
/// the caller doesn't own that a grant admits it to.
#[derive(Debug)]
pub struct CellFindParams<'a> {
    pub ids: Option<&'a [Uuid]>,
    pub kind: Option<&'a str>,
    pub visibility: Option<CellVisibility>,
    pub ref_hash: Option<&'a str>,
    pub created_by: Option<Uuid>,
    pub path_prefix: Option<&'a str>,
    /// Scope to a directory subtree by governing root (the feed key).
    pub root_id: Option<Uuid>,
    /// The children of one cell (`cell.parent_id = ?`).
    pub parent_id: Option<Uuid>,
    /// The caller the visibility predicate binds — one value for the owner,
    /// admin and grant arms, so visibility and grant admission can't
    /// be read for two different callers. The default is anonymous.
    pub caller: CellCaller<'a>,
    /// Restrict the result to cells the caller doesn't own that a grant admits
    /// it to (`shared_with: 'me'`,
    /// [`cell_shared_with_caller_sql`]); the admin bypass is intentionally
    /// not consulted.
    pub shared_with_caller_only: bool,
    pub order_by: CellFindOrderBy,
    pub order_direction: FindPageDirection,
    /// The most rows to read. To see past a page that ends by it, ask for one
    /// row more than the page holds.
    pub limit: i64,
    /// The most `data` the page holds, in bytes of jsonb text
    /// ([`query_cell_data_bytes`]). The first cell is given whatever its size.
    /// A `cell_find` passes `fuz_cell_actions`' `CELL_FIND_DATA_BYTES_MAX`.
    pub data_bytes_max: i64,
    /// The position to read after, in this order (a parsed cursor); `None`
    /// for the first page.
    pub after: Option<FindPagePosition>,
}

impl CellFindParams<'_> {
    /// Every cell an anonymous caller may view, newest first, within the two
    /// bounds.
    #[must_use]
    pub const fn new(limit: i64, data_bytes_max: i64) -> Self {
        Self {
            ids: None,
            kind: None,
            visibility: None,
            ref_hash: None,
            created_by: None,
            path_prefix: None,
            root_id: None,
            parent_id: None,
            caller: CellCaller::Anonymous,
            shared_with_caller_only: false,
            order_by: CellFindOrderBy::CreatedAt,
            order_direction: FindPageDirection::Desc,
            limit,
            data_bytes_max,
            after: None,
        }
    }
}

/// A row [`query_cell_find`] reads: the cell, the caller's level on it, and its
/// position under the page's order key. Twin of the TS `CellFindRow`.
#[derive(Debug, Clone)]
pub struct CellFindRow {
    pub cell: CellRow<JsonText>,
    /// The caller's level on the cell ([`cell_access_sql`]).
    pub access: CellAccess,
    /// The row's position under the order's key, for the next cursor.
    pub position: FindPagePosition,
    /// The next of the at most `limit` cells this read matched, given or left
    /// out for `data_bytes_max`. `None` on the last of them, even when `limit`
    /// cut the read: ask for one row more to see past it. For the server
    /// alone, so no answer carries it.
    pub page_next_id: Option<Uuid>,
}

/// Find one keyset page of cells under the visibility predicate, or — when
/// `shared_with_caller_only` — only cells the caller has a grant on, each with
/// the caller's level and its page position.
///
/// Rows come in the order's key ([`CellFindOrderBy::key_sql`]) then `id`, both
/// in the order's direction, after `params.after` when given, so a page
/// boundary between equal timestamps is stable and a row added between two
/// fetches doesn't shift the next page. Twin of the TS `query_cell_find`.
///
/// A page ends before `limit` where its cells' `data` passes `data_bytes_max`,
/// so a short page isn't the last one. The next page starts after the last row
/// kept, when that row has a `page_next_id`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure, an unknown `access` text
/// included.
pub async fn query_cell_find<C: GenericClient + ?Sized>(
    client: &C,
    params: &CellFindParams<'_>,
) -> Result<Vec<CellFindRow>, CellError> {
    let key = params.order_by.key_sql();
    let direction = params.order_direction;
    let visibility = params.visibility.map(CellVisibility::as_str);
    // The caller's `(role, scope_id)` pairs, materialized once per query.
    let caller_role_grants = caller_role_grants_cte("$11", "$12");
    let caller_params = CellCallerSqlParams {
        is_admin: "$7",
        actor_id: "$8",
    };
    let projection = format!(
        "{cols}, {access} AS access, {micros} AS page_micros",
        cols = cell_columns("c"),
        access = cell_access_sql("c", caller_params),
        micros = find_page_key_micros_sql(key),
    );
    // The position after, when given, at `$15`–`$16`.
    let after = if params.after.is_some() {
        format!(
            "\n               AND {}",
            find_page_key_after_sql(key, "c.id", 15, 16, FindPageIdKind::Uuid, direction)
        )
    } else {
        String::new()
    };
    // The caller's `(role, scope_id)` pairs materialize once via a CTE so
    // the role-grant predicate doesn't re-scan `unnest()` per outer row.
    // `starts_with(path, $5)` (not `LIKE`) so caller wildcards match
    // literally. Column refs + validated order tokens are interpolated;
    // user values flow only through the param array.
    let visible = if params.shared_with_caller_only {
        // The caller's grant footprint (`cell_shared_with_caller_sql`, the
        // caller at `$8`) in place of the visibility predicate. `$7` (admin
        // bypass) is not consulted by the filter — "what's shared with me" is
        // the caller's grant footprint, not every cell — but reads in the
        // projected level, where an admin manages every cell.
        cell_shared_with_caller_sql("c", "$8")
    } else {
        // The view rule (`can_view_cell_sql`).
        can_view_cell_sql("c", caller_params)
    };
    // The filters, the cursor and the limit choose the ids, and the walk
    // (`cell_page_within_sql`) reads the cells.
    let page = format!(
        "SELECT row_number() OVER (ORDER BY {page_order}) AS n, p.id
           FROM (
             SELECT c.id, {key} AS key FROM cell c
             WHERE c.deleted_at IS NULL
               AND ($1::text IS NULL OR c.kind = $1::text)
               AND ($2::text IS NULL OR c.visibility = $2::text)
               AND ($3::text IS NULL OR c.refs @> ARRAY[$3]::text[])
               AND ($4::uuid IS NULL OR c.created_by = $4)
               AND ($5::text IS NULL OR starts_with(c.path, $5))
               AND ($6::uuid[] IS NULL OR c.id = ANY($6))
               AND ($13::uuid IS NULL OR c.root_id = $13)
               AND ($10::uuid IS NULL OR c.parent_id = $10)
               AND {visible}{after}
             ORDER BY {order}
             LIMIT $9
           ) p",
        page_order = find_page_key_order_sql("p.key", "p.id", direction),
        order = find_page_key_order_sql(key, "c.id", direction),
    );
    let sql = cell_page_within_sql(&caller_role_grants, &page, &projection, "$14");
    let [is_admin, actor_id, role_grant_roles, role_grant_scope_ids] = params.caller.sql_params();
    let after_micros = params.after.as_ref().map(|p| p.micros);
    let after_id = params.after.as_ref().map(|p| p.id.as_str());
    let mut values: Vec<&(dyn ToSql + Sync)> = vec![
        &params.kind,
        &visibility,
        &params.ref_hash,
        &params.created_by,
        &params.path_prefix,
        &params.ids,
        is_admin,
        actor_id,
        &params.limit,
        &params.parent_id,
        role_grant_roles,
        role_grant_scope_ids,
        &params.root_id,
        &params.data_bytes_max,
    ];
    if params.after.is_some() {
        values.push(&after_micros);
        values.push(&after_id);
    }
    let rows = client.query(&sql, &values).await?;
    rows.iter()
        .map(|row| {
            let id: Uuid = row.get(col!(CELL_COLUMNS, "id"));
            Ok(CellFindRow {
                cell: decode_text_row(row)?,
                access: decode_access(row)?,
                position: FindPagePosition {
                    micros: row.get("page_micros"),
                    id: id.to_string(),
                },
                page_next_id: row.get("page_next_id"),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::extract_refs;
    use crate::cell_schema::CellVisibility;

    /// A well-formed fact hash whose digest is `c` repeated.
    fn hash_of(c: char) -> String {
        format!("blake3:{}", c.to_string().repeat(64))
    }

    #[test]
    fn extract_refs_walks_nested_strings() {
        let (a, b, c) = (hash_of('a'), hash_of('b'), hash_of('c'));
        let data = json!({
            "kind": "doc",
            "cover": a,
            "nested": {"attachments": [b, "not-a-ref", c]},
            "count": 3,
        });
        let refs = extract_refs(&data).unwrap();
        assert_eq!(refs, vec![a, b, c]);
    }

    #[test]
    fn extract_refs_returns_lexicographically_sorted() {
        // Traversal order would surface `c…` before `a…`; the result must
        // be sorted regardless of input order (and regardless of `HashSet`
        // iteration order) so the stored `text[]` is byte-identical to the TS
        // twin's `derive_cell_refs` output for the same `data`.
        let data = json!({
            "cover": hash_of('c'),
            "nested": {"attachments": [hash_of('a'), hash_of('b')]},
        });
        let refs = extract_refs(&data).unwrap();
        assert_eq!(refs, vec![hash_of('a'), hash_of('b'), hash_of('c')]);
    }

    #[test]
    fn extract_refs_dedupes_and_returns_none_when_empty() {
        let x = hash_of('0');
        let dup = json!([x, x, {"a": x}]);
        assert_eq!(extract_refs(&dup).unwrap(), vec![x]);
        assert!(extract_refs(&json!({"kind": "note", "n": 1})).is_none());
        assert!(extract_refs(&json!("plain string")).is_none());
    }

    #[test]
    fn extract_refs_takes_whole_exact_hashes_only() {
        let exact = format!("blake3:{}", "0123456789abcdef".repeat(4));
        // The exact grammar: a whole string, `blake3:` + 64 lowercase hex.
        assert_eq!(
            extract_refs(&json!({"f": exact})).unwrap(),
            vec![exact.clone()]
        );
        for not_a_ref in [
            // a short or malformed digest
            "blake3:zz".to_owned(),
            "blake3:".to_owned(),
            format!("blake3:{}", "a".repeat(63)),
            format!("blake3:{}", "a".repeat(65)),
            // uppercase hex — off-grammar on the TS twin's `FACT_HASH_EXACT`
            exact.to_uppercase().replacen("BLAKE3:", "blake3:", 1),
            // a hash inside prose, or wrapped in markup or whitespace
            format!("see {exact} for details"),
            format!("![cover]({exact})"),
            format!(" {exact}"),
            format!("{exact}\n"),
            // another algorithm token
            format!("sha256:{}", "a".repeat(64)),
        ] {
            assert!(
                extract_refs(&json!({"f": not_a_ref})).is_none(),
                "{not_a_ref:?} is not a ref"
            );
        }
        // An object key is never a ref, only values are.
        assert!(extract_refs(&json!({ exact: 1 })).is_none());
    }

    #[test]
    fn visibility_round_trips_through_db_token() {
        for v in [CellVisibility::Private, CellVisibility::Public] {
            assert_eq!(CellVisibility::from_db(v.as_str()), Some(v));
        }
        assert_eq!(CellVisibility::from_db("bogus"), None);
    }
}
