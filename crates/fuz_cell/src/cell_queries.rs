//! Raw queries against the `cell` table.
//!
//! Mirrors `fuz_app`'s `db/cell_queries.ts` for the 5 first-cut verbs.
//! `refs` is auto-derived from `data` on create / update (depth-first
//! walk for string values that are exactly a fact hash — callers never pass
//! `refs`).
//! Soft delete via `deleted_at`; reads exclude tombstones. `path`
//! uniqueness is global (`idx_cell_path_unique`, partial on active rows).
//!
//! Timestamps project SQL-side as UTC ISO-8601 strings (the workspace
//! `tokio-postgres` has no time-type feature) and `data` round-trips
//! through `::text` (no `with-serde_json` feature). `grant_count` is a
//! correlated subquery over the cell's `cell_grant` rows.

use std::collections::HashSet;

use deadpool_postgres::GenericClient;
use fuz_auth::RequestActorContext;
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns};
use serde_json::Value;
use uuid::Uuid;

use crate::cell_access_sql::{
    CellAccess, CellViewer, CellViewerSqlParams, RootReviewer, caller_role_grants_cte,
    can_view_cell_sql, cell_access_sql, cell_shared_with_caller_sql, cell_steward_sql,
    root_reviewer_sql,
};
use crate::cell_schema::{
    CellListOrderBy, CellListOrderDir, CellReviewOutcome, CellRow, CellViewRow, CellVisibility,
};
use crate::error::CellError;

/// Soft cap on a `cell_list` page (mirrors TS `CELL_LIST_LIMIT_MAX`).
pub const CELL_LIST_LIMIT_MAX: i64 = 200;
/// Default `cell_list` page size when the caller omits `limit` (mirrors
/// TS `CELL_LIST_LIMIT_DEFAULT`).
pub const CELL_LIST_LIMIT_DEFAULT: i64 = 50;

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
/// after `data`; `parent_id` / `root_id` / `review_state` / `revision` /
/// `policy` (the directory tree, the review lifecycle and the content
/// version, and a root's contribution policy)
/// project right after `refs`.
///
/// Twin of `fuz_app`'s `CELL_COLUMNS`. The PG-gated `columns` integration
/// test asserts this names every live column, so a column added to the DDL
/// but not here fails loud instead of silently vanishing from every read.
pub const CELL_COLUMNS: [&str; 16] = [
    "id",
    "data",
    "kind",
    "visibility",
    "path",
    "refs",
    "parent_id",
    "root_id",
    "review_state",
    "revision",
    "policy",
    "created_at",
    "updated_at",
    "deleted_at",
    "created_by",
    "updated_by",
];

/// The `CellRow` projection (decoded positionally by [`decode_row`]):
/// [`CELL_COLUMNS`] qualified by `alias` plus the correlated `grant_count`
/// subquery. `alias` is the row qualifier — the table name (`"cell"`) for
/// single-table reads + `RETURNING`, the query alias (`"c"`) for `cell_list`.
/// `data` / `policy` / `visibility` project through `::text` (no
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
        "data" | "policy" | "visibility" => Some(format!("{alias}.{col}::text")),
        _ => timestamps(col),
    });
    format!(
        "{columns}, (SELECT COUNT(*)::int FROM cell_grant WHERE cell_id = {alias}.id) AS grant_count"
    )
}

/// Decode the [`cell_columns`] projection positionally — each index resolved
/// by column name at compile time (`fuz_db::col!`), so it follows
/// [`CELL_COLUMNS`] however that const evolves; the appended `grant_count`
/// indexes from the const's length.
fn decode_row(row: &tokio_postgres::Row) -> Result<CellRow, CellError> {
    let data_text: String = row.get(col!(CELL_COLUMNS, "data"));
    let data: Value = serde_json::from_str(&data_text).map_err(|source| CellError::DecodeJson {
        column: "data",
        source,
    })?;
    let visibility_text: String = row.get(col!(CELL_COLUMNS, "visibility"));
    let visibility = CellVisibility::from_db(&visibility_text)
        .ok_or_else(|| CellError::Decode(format!("visibility: {visibility_text:?}")))?;
    let policy_text: Option<String> = row.get(col!(CELL_COLUMNS, "policy"));
    let policy: Option<Value> = policy_text
        .map(|text| serde_json::from_str(&text))
        .transpose()
        .map_err(|source| CellError::DecodeJson {
            column: "policy",
            source,
        })?;
    Ok(CellRow {
        id: row.get(col!(CELL_COLUMNS, "id")),
        data,
        kind: row.get(col!(CELL_COLUMNS, "kind")),
        visibility,
        path: row.get(col!(CELL_COLUMNS, "path")),
        refs: row.get(col!(CELL_COLUMNS, "refs")),
        parent_id: row.get(col!(CELL_COLUMNS, "parent_id")),
        root_id: row.get(col!(CELL_COLUMNS, "root_id")),
        review_state: row.get(col!(CELL_COLUMNS, "review_state")),
        revision: row.get(col!(CELL_COLUMNS, "revision")),
        policy,
        created_at: row.get(col!(CELL_COLUMNS, "created_at")),
        updated_at: row.get(col!(CELL_COLUMNS, "updated_at")),
        deleted_at: row.get(col!(CELL_COLUMNS, "deleted_at")),
        created_by: row.get(col!(CELL_COLUMNS, "created_by")),
        updated_by: row.get(col!(CELL_COLUMNS, "updated_by")),
        grant_count: row.get(CELL_COLUMNS.len()),
    })
}

/// Insert a cell, deriving `refs` from `data`.
///
/// Born at `revision = 0`. `policy` is a root's contribution policy (the
/// table CHECK refuses one on a cell with a parent, or one that isn't a JSON
/// object). `updated_by` is left NULL (meaningful only after a real edit). `path`
/// collisions surface as the `tokio_postgres` unique-violation error for
/// the handler to translate.
///
/// # Errors
///
/// [`CellError::Db`] on driver / constraint failure; [`CellError::Decode`]
/// or [`CellError::DecodeJson`] if the returned row is malformed.
#[expect(
    clippy::too_many_arguments,
    reason = "positional create params mirror the kind hoist + the directory-tree columns; a struct would add ceremony for two callsites"
)]
pub async fn query_cell_create<C: GenericClient + ?Sized>(
    client: &C,
    data: &Value,
    kind: Option<&str>,
    visibility: Option<CellVisibility>,
    path: Option<&str>,
    parent_id: Option<Uuid>,
    root_id: Option<Uuid>,
    review_state: Option<&str>,
    policy: Option<&Value>,
    created_by: Option<Uuid>,
) -> Result<CellRow, CellError> {
    let refs = extract_refs(data);
    let data_text = data.to_string();
    let policy_text = policy.map(Value::to_string);
    let visibility = visibility.map(CellVisibility::as_str);
    let sql = format!(
        "INSERT INTO cell (data, kind, visibility, path, refs, parent_id, root_id, review_state, policy, created_by)
         VALUES ($1::text::jsonb, $2, COALESCE($3::text::cell_visibility, 'private'::cell_visibility), $4, $5::text[], $6, $7, $8, $9::text::jsonb, $10)
         RETURNING {cols}",
        cols = cell_columns("cell"),
    );
    let row = client
        .query_one(
            &sql,
            &[
                &data_text,
                &kind,
                &visibility,
                &path,
                &refs,
                &parent_id,
                &root_id,
                &review_state,
                &policy_text,
                &created_by,
            ],
        )
        .await?;
    decode_row(&row)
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

/// What [`query_cell_for_viewer`] answers: a live cell and the caller's
/// level on it. Twin of TS `{cell, access}`.
#[derive(Debug, Clone)]
pub struct CellForViewer {
    /// The cell.
    pub cell: CellRow,
    /// The caller's level on it ([`cell_access_sql`]).
    pub access: CellAccess,
}

/// What [`query_cell_for_viewer_with_review`] answers: [`CellForViewer`]
/// with the caller's review standing on the cell.
#[derive(Debug, Clone)]
pub struct CellForViewerWithReview {
    /// The cell.
    pub cell: CellRow,
    /// The caller's level on it ([`cell_access_sql`]).
    pub access: CellAccess,
    /// How the caller reviews the contributions under the cell, computed as
    /// if any cell were a root ([`root_reviewer_sql`]), `None` when it
    /// doesn't: meaningful only for a root, since a contribution's owner reads
    /// [`RootReviewer::Manager`] on it.
    pub reviewer: Option<RootReviewer>,
    /// Whether the steward arm admits the caller ([`cell_steward_sql`]): a
    /// reviewer of the cell's live governing root reading a pending or
    /// rejected contribution. Never part of `access`, since a steward may
    /// lack view; only the surfaces [`crate::cell_steward`] names consult it.
    pub steward: bool,
}

/// Where the one read binds the caller, after the cell id at `$1`.
const FOR_VIEWER_PARAMS: CellViewerSqlParams<'static> = CellViewerSqlParams {
    is_admin: "$2",
    actor_id: "$3",
};

/// The one read's statement: the role-grants CTE, the row, and the caller's
/// level (`access`), then with `review` the reviewer and steward answers (the
/// moderator roles at `$6`). Both statements share every other text, so the
/// level can't differ between them.
fn cell_for_viewer_sql(review: bool) -> String {
    let review_columns = if review {
        format!(
            ",
               {reviewer} AS reviewer,
               {steward} AS steward",
            reviewer = root_reviewer_sql("c", FOR_VIEWER_PARAMS, "$6"),
            steward = cell_steward_sql("c", FOR_VIEWER_PARAMS, "$6"),
        )
    } else {
        String::new()
    };
    format!(
        "WITH {cte}
         SELECT {cols},
           {access} AS access{review_columns}
         FROM cell c
         WHERE c.id = $1 AND c.deleted_at IS NULL",
        cte = caller_role_grants_cte("$4", "$5"),
        cols = cell_columns("c"),
        access = cell_access_sql("c", FOR_VIEWER_PARAMS),
    )
}

/// The `access` column, after [`cell_columns`]' appended `grant_count`.
const FOR_VIEWER_ACCESS: usize = CELL_COLUMNS.len() + 1;
/// The `reviewer` column of the review statement.
const FOR_VIEWER_REVIEWER: usize = CELL_COLUMNS.len() + 2;
/// The `steward` column of the review statement.
const FOR_VIEWER_STEWARD: usize = CELL_COLUMNS.len() + 3;

/// Decode the one read's `access` column, refusing a text no level names.
fn decode_access(row: &tokio_postgres::Row) -> Result<CellAccess, CellError> {
    let text: String = row.get(FOR_VIEWER_ACCESS);
    CellAccess::from_db(&text).ok_or_else(|| CellError::Decode(format!("access: {text:?}")))
}

/// Fetch a live cell by id with the caller's [`CellAccess`] on it
/// ([`cell_access_sql`]), in one statement — the one read a cell gate decides
/// on. [`query_cell_for_viewer_with_review`] adds the review answers.
///
/// `None` for a missing or soft-deleted id; a cell the caller can't view
/// answers its row at [`CellAccess::None`], and the caller masks it as the
/// miss, so each costs this one query. The caller is a request context,
/// never a bare [`CellViewer`], so a gate can't read as
/// [`CellViewer::Unrestricted`], which would be the manager of everything. A
/// caller other than the requester (a proposal's author, a context read
/// afresh) passes its own context.
///
/// Under a row lock, read the level with this as a second statement after the
/// lock, never as a column of the locking `SELECT`: at READ COMMITTED a lock
/// that waited re-reads only the row it locked, while a subquery on
/// `cell_grant` keeps the statement's first snapshot, so a grant revoked
/// during the wait would still admit.
///
/// Twin of TS `query_cell_for_viewer`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure, an unknown `access` text
/// included.
pub async fn query_cell_for_viewer<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    id: Uuid,
) -> Result<Option<CellForViewer>, CellError> {
    let viewer = CellViewer::new(auth);
    let [is_admin, actor_id, roles, scope_ids] = viewer.sql_params();
    let row = client
        .query_opt(
            &cell_for_viewer_sql(false),
            &[&id, is_admin, actor_id, roles, scope_ids],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(CellForViewer {
        cell: decode_row(&row)?,
        access: decode_access(&row)?,
    }))
}

/// [`query_cell_for_viewer`] with the caller's review standing on the cell
/// ([`CellForViewerWithReview`]), in the same one statement.
///
/// `moderator_roles` is the registry's
/// [`RoleRegistry::moderator_roles`](fuz_auth::RoleRegistry::moderator_roles).
/// The steward column is NULL where a review marker it compares is NULL (an
/// unreviewed cell), so it decodes as `Option<bool>` and only `Some(true)`
/// admits. Twin of TS `query_cell_for_viewer_with_review`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure, an unknown `access` or
/// `reviewer` text included.
pub async fn query_cell_for_viewer_with_review<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    id: Uuid,
    moderator_roles: &[String],
) -> Result<Option<CellForViewerWithReview>, CellError> {
    let viewer = CellViewer::new(auth);
    let [is_admin, actor_id, roles, scope_ids] = viewer.sql_params();
    let row = client
        .query_opt(
            &cell_for_viewer_sql(true),
            &[&id, is_admin, actor_id, roles, scope_ids, &moderator_roles],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let reviewer_text: Option<String> = row.get(FOR_VIEWER_REVIEWER);
    let reviewer = reviewer_text
        .map(|text| {
            RootReviewer::from_db(&text)
                .ok_or_else(|| CellError::Decode(format!("reviewer: {text:?}")))
        })
        .transpose()?;
    Ok(Some(CellForViewerWithReview {
        cell: decode_row(&row)?,
        access: decode_access(&row)?,
        reviewer,
        steward: row.get::<_, Option<bool>>(FOR_VIEWER_STEWARD) == Some(true),
    }))
}

/// The subset of `ids` the caller may view, in one query.
///
/// Through the view rule's one SQL form ([`can_view_cell_sql`]), reading no
/// payload: what a relation read filters its far ends by, so an editor of a public parent
/// can't enumerate private children by id, nor a public cell leak the
/// existence of private linked cells.
///
/// Soft-deleted cells and ids with no cell are absent (not viewable).
/// Duplicates in `ids` are harmless. The steward arm doesn't apply: a
/// bundle's far end is no review queue ([`crate::cell_steward`]). Twin of TS
/// `query_cell_visible_ids`.
///
/// # Errors
///
/// [`CellError`] on driver failure.
pub async fn query_cell_visible_ids<C: GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    ids: &[Uuid],
) -> Result<HashSet<Uuid>, CellError> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let mut distinct = ids.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    let sql = format!(
        "WITH {cte}
         SELECT c.id FROM cell c
         WHERE c.id = ANY($1::uuid[]) AND c.deleted_at IS NULL
           AND {can_view}",
        cte = caller_role_grants_cte("$4", "$5"),
        can_view = can_view_cell_sql("c", FOR_VIEWER_PARAMS),
    );
    let viewer = CellViewer::new(auth);
    let [is_admin, actor_id, roles, scope_ids] = viewer.sql_params();
    let rows = client
        .query(&sql, &[&distinct, is_admin, actor_id, roles, scope_ids])
        .await?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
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
/// result by `id` and decides viewability per row. A caller that needs only
/// the view check reads [`query_cell_view_load_many`] instead.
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

/// Bulk-load the active cells among `ids` that `viewer` may view, refusing a
/// set too large to copy.
///
/// Each occurrence in `ids` counts, so a cell named twice weighs twice — what
/// a copy of every slot would write. The weight is the `data` in bytes of
/// jsonb text. `None` when the total passes `data_bytes_max`. One statement
/// checks the view, weighs, and loads, so no row is loaded past the bound and
/// none can grow or turn private between the steps. Tombstones, unmatched ids,
/// and cells the viewer can't view are absent and weigh nothing.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_load_many_within<C: GenericClient + ?Sized>(
    client: &C,
    viewer: &CellViewer<'_>,
    ids: &[Uuid],
    data_bytes_max: i64,
) -> Result<Option<Vec<CellRow>>, CellError> {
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
            CellViewerSqlParams {
                is_admin: "$3",
                actor_id: "$4",
            }
        ),
        cols = cell_columns("cell"),
    );
    let [is_admin, actor_id, roles, scope_ids] = viewer.sql_params();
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
        .map(decode_row)
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The columns a view check reads ([`CellViewRow`]) — a subset of
/// [`CELL_COLUMNS`], pinned to it by a unit test, so the base const's drift
/// guard covers it. Twin of `fuz_app`'s `CELL_VIEW_COLUMNS`.
pub const CELL_VIEW_COLUMNS: [&str; 4] = ["id", "visibility", "review_state", "created_by"];

/// Decode the [`CELL_VIEW_COLUMNS`] projection (`visibility` read as text).
fn decode_view_row(row: &tokio_postgres::Row) -> Result<CellViewRow, CellError> {
    let visibility_text: String = row.get(col!(CELL_VIEW_COLUMNS, "visibility"));
    let visibility = CellVisibility::from_db(&visibility_text)
        .ok_or_else(|| CellError::Decode(format!("visibility: {visibility_text:?}")))?;
    Ok(CellViewRow {
        id: row.get(col!(CELL_VIEW_COLUMNS, "id")),
        visibility,
        review_state: row.get(col!(CELL_VIEW_COLUMNS, "review_state")),
        created_by: row.get(col!(CELL_VIEW_COLUMNS, "created_by")),
    })
}

/// Bulk-load the active cells among `ids` for a view check.
///
/// Reads the [`CELL_VIEW_COLUMNS`] alone, not the payload. Soft-deleted cells
/// and ids with no row are absent. Backs the batched relation-read filter
/// ([`crate::cell_relation_visibility::filter_visible_targets`]).
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_view_load_many<C: GenericClient + ?Sized>(
    client: &C,
    ids: &[Uuid],
) -> Result<Vec<CellViewRow>, CellError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {cols} FROM cell WHERE id = ANY($1::uuid[]) AND deleted_at IS NULL",
        cols = qualify_columns(&CELL_VIEW_COLUMNS, "cell", |col| match col {
            "visibility" => Some("cell.visibility::text".to_owned()),
            _ => None,
        }),
    );
    let rows = client.query(&sql, &[&ids]).await?;
    rows.iter().map(decode_view_row).collect()
}

/// Lock a live cell's row for a content write and read it under the lock.
///
/// What a content verb decides on (`review_state`, `revision`): a direct
/// write, or a staged proposal. Returns `None` when no live row matched.
///
/// `FOR NO KEY UPDATE`, the strength of the write's own `UPDATE`: a
/// `cell_review` decision and a concurrent content write take turns on it, so
/// a decision never covers content it didn't read and a write never lands
/// unreviewed on a cell admitted under it; the `FOR KEY SHARE` a `cell_field`
/// / `cell_item` insert takes on the cells it references is left unblocked.
/// The first lock a content write takes on the cell row; a proposal row comes
/// after it. Twin of `fuz_app`'s `query_cell_lock_for_write`.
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

/// Partial update via per-field `CASE WHEN provided`. `refs` is re-derived
/// when `data` is provided; `updated_at` always bumps. Returns `None`
/// when no active row matched (deleted or never existed).
///
/// `path` and `updated_by` are tri-state: `None` keeps the column,
/// `Some(None)` clears it, `Some(Some(v))` sets it. A write no actor made (a
/// git push hook's metadata) keeps `updated_by`, as the TS twin's
/// `query_cell_update` does when its patch carries none.
///
/// A patch carrying `data` or `path` is a content write: `revision` moves on
/// by one in the same statement, unless `bump_revision` is `false` (a
/// proposal's replay, which moves it once for the whole apply through
/// [`query_cell_bump_revision`]). A visibility-only (or empty) patch moves no
/// revision.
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
    bump_revision: bool,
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
    let bump = bump_revision && (data_provided || path_provided);
    let sql = format!(
        "UPDATE cell SET
           data       = CASE WHEN $2::bool THEN $3::text::jsonb ELSE data END,
           refs       = CASE WHEN $2::bool THEN $4::text[] ELSE refs END,
           path       = CASE WHEN $5::bool THEN $6 ELSE path END,
           updated_by = CASE WHEN $7::bool THEN $8 ELSE updated_by END,
           visibility = CASE WHEN $9::bool THEN $10::text::cell_visibility ELSE visibility END,
           revision   = CASE WHEN $11::bool THEN revision + 1 ELSE revision END,
           updated_at = NOW()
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
                &bump,
            ],
        )
        .await?;
    row.as_ref().map(decode_row).transpose()
}

/// Move a live cell's `revision` on by one.
///
/// A content write made through a sibling table (a `cell_field` row whose source is the cell, a `cell_item`
/// row whose parent is), or a proposal's whole replay. A direct sibling
/// write passes `updated_by: None` and stamps neither `updated_at` nor
/// `updated_by` (the cell's own columns didn't change); a proposal's apply
/// passes its author, stamping `updated_by` and `updated_at` whatever its
/// ops touched. Returns the new revision, `None` when no live cell has the
/// id.
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_cell_bump_revision<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    updated_by: Option<Uuid>,
) -> Result<Option<i32>, CellError> {
    let row =
        match updated_by {
            None => {
                client
                    .query_opt(
                        "UPDATE cell SET revision = revision + 1
                     WHERE id = $1 AND deleted_at IS NULL
                     RETURNING revision",
                        &[&id],
                    )
                    .await?
            }
            Some(updated_by) => client
                .query_opt(
                    "UPDATE cell SET revision = revision + 1, updated_by = $2, updated_at = NOW()
                     WHERE id = $1 AND deleted_at IS NULL
                     RETURNING revision",
                    &[&id, &updated_by],
                )
                .await?,
        };
    Ok(row.map(|row| row.get(0)))
}

/// Write a contribution's `review_state`.
///
/// The review outcome `cell_review` computed over its decisions. `updated_at`
/// is stamped, `updated_by` is not (below); `visibility` is untouched (the marker alone hides a contribution).
/// Returns `None` when no live row at `expected_revision` in an allowed
/// from-state matched: `pending`, or `admitted` when the outcome is
/// `rejected`, as the TS twin's WHERE binds the write to the content the
/// decision was made on.
///
/// The caller holds the row's lock ([`query_cell_lock_for_write`]) and has
/// checked the transition ([`crate::cell_review::cell_review_is_decidable`])
/// and the revision reviewed against the locked row; the WHERE holds both
/// again, so a direct caller can't move `rejected` back to `admitted` or
/// write over a newer revision. `review_state` is
/// **not** writable through [`query_cell_update`] — gating it on this
/// dedicated query, behind the handler's authority check over the governing
/// root, is what stops an author admitting their own pending cell.
///
/// `updated_by` is left as it was: the marker is not content, and stamping
/// the reviewer there would name them to every reader of the cell.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_set_review_state<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    review_state: CellReviewOutcome,
    expected_revision: i32,
) -> Result<Option<CellRow>, CellError> {
    let sql = format!(
        "UPDATE cell SET review_state = $2, updated_at = NOW()
         WHERE id = $1 AND deleted_at IS NULL
           AND revision = $3
           AND (review_state = '{pending}'
             OR ($2::text = '{rejected}' AND review_state = '{admitted}'))
         RETURNING {cols}",
        pending = crate::cell_review::CELL_REVIEW_PENDING,
        rejected = crate::cell_review::CELL_REVIEW_REJECTED,
        admitted = crate::cell_review::CELL_REVIEW_ADMITTED,
        cols = cell_columns("cell"),
    );
    let row = client
        .query_opt(&sql, &[&id, &review_state.as_str(), &expected_revision])
        .await?;
    row.as_ref().map(decode_row).transpose()
}

/// What [`query_cell_set_policy`] answers: the updated root and the policy it
/// replaced. Twin of `fuz_app`'s `CellSetPolicyResult`.
#[derive(Debug, Clone)]
pub struct CellSetPolicyResult {
    pub cell: CellRow,
    /// The root's `policy` as the `UPDATE` found it, under the row lock it
    /// writes with.
    pub previous_policy: Option<Value>,
}

/// Replace a root's contribution `policy` (the `cell_policy_set` verb's
/// write); `None` clears it.
///
/// The `WHERE` carries `parent_id IS NULL`, so only a root ever takes a
/// policy, the table CHECK's rule restated where the write is. `updated_at` /
/// `updated_by` are stamped. Returns `None` when no active root matched (a
/// raced delete).
///
/// The replaced policy is read by the statement that writes, from a
/// `FOR UPDATE` subquery: a concurrent set waits on that row lock and then
/// reads the committed value, so the audit's `previous_policy` is the value
/// this write replaced, never one a racing set already overwrote.
///
/// `policy` is **not** writable through [`query_cell_update`] — `data` writes
/// gate on edit authority, which an editor grant carries, and the policy is
/// what decides who may contribute under the root, so it changes only through
/// this dedicated query behind the handler's manage-tier check.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_set_policy<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    policy: Option<&Value>,
    updated_by: Option<Uuid>,
) -> Result<Option<CellSetPolicyResult>, CellError> {
    let policy_text = policy.map(Value::to_string);
    let sql = format!(
        "UPDATE cell SET
           policy = $2::text::jsonb,
           updated_by = $3,
           updated_at = NOW()
         FROM (
           SELECT p.id, p.policy AS previous_policy FROM cell p
           WHERE p.id = $1 AND p.deleted_at IS NULL AND p.parent_id IS NULL
           FOR UPDATE
         ) prev
         WHERE cell.id = prev.id
         RETURNING {cols}, prev.previous_policy::text",
        cols = cell_columns("cell"),
    );
    let Some(row) = client
        .query_opt(&sql, &[&id, &policy_text, &updated_by])
        .await?
    else {
        return Ok(None);
    };
    let cell = decode_row(&row)?;
    // after the projection's columns and its appended `grant_count`
    let previous_text: Option<String> = row.get(CELL_COLUMNS.len() + 1);
    let previous_policy = previous_text
        .map(|text| serde_json::from_str(&text))
        .transpose()
        .map_err(|source| CellError::DecodeJson {
            column: "previous_policy",
            source,
        })?;
    Ok(Some(CellSetPolicyResult {
        cell,
        previous_policy,
    }))
}

/// Soft-delete a cell. Returns `true` when an active row was tombstoned,
/// `false` when none matched (already deleted / never existed).
///
/// Takes no scope lock and tears no scope down. A caller deleting a cell that
/// may be a role-grant scope ([`CellScopeExists`](crate::cell_scope::CellScopeExists))
/// takes `fuz_auth::query_scope_lock_exclusive` first, holding no row, and
/// ends the scope's grants and offers
/// (`fuz_auth::query_role_grant_revoke_for_scope`), as the `cell_delete`
/// action does for a cell of a registered scope kind. Not recursive: a
/// descendant stays live.
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_cell_delete<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    deleted_by: Option<Uuid>,
) -> Result<bool, CellError> {
    let row = client
        .query_opt(
            "UPDATE cell SET deleted_at = NOW(), updated_at = NOW(), updated_by = $2
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id",
            &[&id, &deleted_by],
        )
        .await?;
    Ok(row.is_some())
}

/// List active cells of one `kind`, newest first (ties by `id`), with **no** visibility
/// predicate.
///
/// Twin of `fuz_app`'s `query_cell_list_by_kind` (`db/cell_queries.ts`) —
/// same `kind = $1 AND deleted_at IS NULL` filter, same `created_at DESC`
/// order, same nullable `LIMIT $2 OFFSET $3`, and the same projection as
/// [`query_cell_list`]. `limit: None` is `LIMIT NULL`, i.e. unbounded: a
/// consumer whose cell kind *is* its resource namespace (the forge's file
/// store) lists the whole namespace, where [`query_cell_list`]'s paged
/// `limit` would silently truncate it.
///
/// Deliberately unfiltered by viewer: a caller reaching for a whole kind has
/// already made the authority decision at its own gate. Use
/// [`query_cell_list`] where the visibility predicate is the point.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_list_by_kind<C: GenericClient + ?Sized>(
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

/// Filter + visibility params for [`query_cell_list`].
///
/// The general predicate mirrors `can_view_cell || can_steward_cell`: admit
/// when admin, owner, or — while the cell's `review_state` admits an audience
/// ([`crate::cell_review`]) — `public` or a `cell_grant` admits the
/// caller (actor- or role-shaped), or — while it admits an editor (`pending`
/// too) — an `editor` grant does; or when the caller owns or moderates the
/// live governing root of a pending or rejected contribution (the steward arm
/// — a moderator holds one of `moderator_roles` among the viewer's role
/// grants, scoped to the root, a global grant never matching; the global
/// admin is already admitted). `shared_with_caller_only` swaps the
/// visibility predicate for the caller's grant footprint
/// ([`cell_shared_with_caller_sql`]): cells another actor owns that a grant
/// admits the caller to, under the same review admission and without the
/// steward arm.
#[derive(Debug, Default)]
pub struct CellListParams<'a> {
    pub ids: Option<&'a [Uuid]>,
    pub kind: Option<&'a str>,
    pub visibility: Option<CellVisibility>,
    pub ref_hash: Option<&'a str>,
    pub created_by: Option<Uuid>,
    pub path_prefix: Option<&'a str>,
    /// Scope to a directory subtree by governing root (feed + mod-queue key).
    pub root_id: Option<Uuid>,
    /// Filter by review lifecycle marker (`pending` = the mod queue).
    ///
    /// The visibility predicate still applies, so `{root_id, review_state:
    /// "pending"}` is the queue for the callers who review it — a global
    /// admin, and the governing root's owner and moderators through the
    /// steward arm — while each author sees only their own entries.
    pub review_state: Option<&'a str>,
    /// The caller the visibility predicate binds — one value for the owner,
    /// admin, grant and steward arms, so visibility and grant admission can't
    /// be read for two different callers. The default is anonymous.
    pub viewer: CellViewer<'a>,
    /// The registry's [`RoleRegistry::moderator_roles`](fuz_auth::RoleRegistry::moderator_roles)
    /// — the steward arm admits a caller holding one of them scoped to the
    /// governing root (`root_reviewer`'s moderator arm), read from the
    /// viewer's role grants. Empty (the default) admits no moderator, so a
    /// direct caller passes `roles.moderator_roles()` to match `root_reviewer`.
    pub moderator_roles: &'a [String],
    /// Restrict the result to cells another actor owns that a grant admits
    /// the caller to (`shared_with: 'me'`,
    /// [`cell_shared_with_caller_sql`]); the admin bypass is intentionally
    /// not consulted.
    pub shared_with_caller_only: bool,
    pub order_by: CellListOrderBy,
    pub order_dir: CellListOrderDir,
    pub limit: i64,
    pub offset: i64,
}

/// List cells under the visibility predicate, or — when
/// `shared_with_caller_only` — only cells the caller has a grant on.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_list<C: GenericClient + ?Sized>(
    client: &C,
    params: &CellListParams<'_>,
) -> Result<Vec<CellRow>, CellError> {
    let order_column = params.order_by.column();
    let order_direction = params.order_dir.sql();
    let visibility = params.visibility.map(CellVisibility::as_str);
    let cols = cell_columns("c");
    // The caller's `(role, scope_id)` pairs, materialized once per query.
    let caller_role_grants = caller_role_grants_cte("$11", "$12");
    let viewer_params = CellViewerSqlParams {
        is_admin: "$7",
        actor_id: "$8",
    };
    // The caller's `(role, scope_id)` pairs materialize once via a CTE so
    // the role-grant predicate doesn't re-scan `unnest()` per outer row.
    // `starts_with(path, $5)` (not `LIKE`) so caller wildcards match
    // literally. Column refs + validated order tokens are interpolated;
    // user values flow only through the param array.
    let sql = if params.shared_with_caller_only {
        // The caller's grant footprint (`cell_shared_with_caller_sql`, the
        // caller at `$8`) in place of the visibility predicate. `$7` (admin
        // bypass) is intentionally not consulted — "what's shared with me" is
        // the caller's grant footprint, not every cell — but is referenced as
        // `IS NOT NULL` to keep the shared param layout valid, as is `$15`
        // (the moderator roles: the steward arm doesn't apply to a grant
        // footprint).
        let shared_with = cell_shared_with_caller_sql("c", "$8");
        format!(
            "WITH {caller_role_grants}
             SELECT {cols} FROM cell c
             WHERE c.deleted_at IS NULL
               AND ($1::text IS NULL OR c.kind = $1::text)
               AND ($2::text::cell_visibility IS NULL OR c.visibility = $2::text::cell_visibility)
               AND ($3::text IS NULL OR c.refs @> ARRAY[$3]::text[])
               AND ($4::uuid IS NULL OR c.created_by = $4)
               AND ($5::text IS NULL OR starts_with(c.path, $5))
               AND ($6::uuid[] IS NULL OR c.id = ANY($6))
               AND ($13::uuid IS NULL OR c.root_id = $13)
               AND ($14::text IS NULL OR c.review_state = $14::text)
               AND {shared_with}
               AND $7::bool IS NOT NULL
               AND $15::text[] IS NOT NULL
             ORDER BY c.{order_column} {order_direction} NULLS LAST, c.id {order_direction}
             LIMIT $9 OFFSET $10"
        )
    } else {
        // The view rule (`can_view_cell_sql`), then the steward arm
        // (`cell_steward_sql`, with the `$15` moderator roles): the caller
        // reviews the live governing root of a pending or rejected
        // contribution. A global admin is already in through `$7`.
        let can_view = can_view_cell_sql("c", viewer_params);
        let steward = cell_steward_sql("c", viewer_params, "$15");
        format!(
            "WITH {caller_role_grants}
             SELECT {cols} FROM cell c
             WHERE c.deleted_at IS NULL
               AND ($1::text IS NULL OR c.kind = $1::text)
               AND ($2::text::cell_visibility IS NULL OR c.visibility = $2::text::cell_visibility)
               AND ($3::text IS NULL OR c.refs @> ARRAY[$3]::text[])
               AND ($4::uuid IS NULL OR c.created_by = $4)
               AND ($5::text IS NULL OR starts_with(c.path, $5))
               AND ($6::uuid[] IS NULL OR c.id = ANY($6))
               AND ($13::uuid IS NULL OR c.root_id = $13)
               AND ($14::text IS NULL OR c.review_state = $14::text)
               AND (
                 {can_view}
                 OR {steward}
               )
             ORDER BY c.{order_column} {order_direction} NULLS LAST, c.id {order_direction}
             LIMIT $9 OFFSET $10"
        )
    };
    let [is_admin, actor_id, role_grant_roles, role_grant_scope_ids] = params.viewer.sql_params();
    let rows = client
        .query(
            &sql,
            &[
                &params.kind,
                &visibility,
                &params.ref_hash,
                &params.created_by,
                &params.path_prefix,
                &params.ids,
                is_admin,
                actor_id,
                &params.limit,
                &params.offset,
                role_grant_roles,
                role_grant_scope_ids,
                &params.root_id,
                &params.review_state,
                &params.moderator_roles,
            ],
        )
        .await?;
    rows.iter().map(decode_row).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{CELL_COLUMNS, CELL_VIEW_COLUMNS, extract_refs};
    use crate::cell_schema::CellVisibility;

    #[test]
    fn view_columns_are_a_subset_of_the_cell_columns() {
        // the base const's drift guard covers the narrow read through this pin
        assert!(fuz_db::columns_not_in(&CELL_VIEW_COLUMNS, &CELL_COLUMNS).is_empty());
    }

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
