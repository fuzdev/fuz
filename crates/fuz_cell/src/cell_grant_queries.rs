//! Raw queries against the `cell_grant` table.
//!
//! Mirrors `fuz_app`'s `db/cell_grant_queries.ts`. `create` upserts on the
//! relevant partial unique index (actor-shaped on `(cell_id, actor_id)`,
//! role-shaped on `(cell_id, role, scope_id)` with `NULLS NOT DISTINCT`),
//! so re-granting the same principal updates `level` + `granted_by` rather
//! than duplicating. `delete` returns the deleted row, which the handler
//! audits. `created_at` projects SQL-side as a UTC ISO-8601 string.

use deadpool_postgres::GenericClient;
use fuz_db::list_page::{
    ListPageDirection, ListPageIdKind, ListPagePosition, list_page_key_after_sql,
    list_page_key_order_sql, list_page_micros_sql,
};
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns};
use uuid::Uuid;

use crate::cell_access_sql::{CellCaller, caller_role_grants_cte, cell_grant_admits_caller_sql};
use crate::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput, CellGrantRow};
use crate::error::CellError;

/// The `cell_grant` table's columns, in projection order.
///
/// `grant_columns` projects them in this order and `decode_grant_row`
/// reads them positionally. Twin of `fuz_app`'s `CELL_GRANT_COLUMNS`; the
/// PG-gated `columns` integration test asserts it names every live column.
pub const CELL_GRANT_COLUMNS: [&str; 8] = [
    "id",
    "cell_id",
    "level",
    "actor_id",
    "role",
    "scope_id",
    "granted_by",
    "created_at",
];

/// The 8-column `CellGrantRow` projection (decoded positionally by
/// [`decode_grant_row`]): [`CELL_GRANT_COLUMNS`] qualified by `alias`.
/// `alias` qualifies the row — the table name (`"cell_grant"`) for
/// single-table reads + `RETURNING`, the join alias (`"g"`) for the
/// caller-match read. `created_at` projects through `fuz_db`'s
/// `iso8601_timestamp_column` for the spine's canonical second-precision UTC
/// ISO-8601 wire shape.
fn grant_columns(alias: &str) -> String {
    qualify_columns(
        &CELL_GRANT_COLUMNS,
        alias,
        iso8601_timestamp_expr(&CELL_GRANT_COLUMNS, &["created_at"], alias),
    )
}

/// Decode the [`grant_columns`] projection positionally.
fn decode_grant_row(row: &tokio_postgres::Row) -> Result<CellGrantRow, CellError> {
    let level_text: String = row.get(col!(CELL_GRANT_COLUMNS, "level"));
    let level = CellGrantLevel::from_db(&level_text)
        .ok_or_else(|| CellError::Decode(format!("level: {level_text:?}")))?;
    Ok(CellGrantRow {
        id: row.get(col!(CELL_GRANT_COLUMNS, "id")),
        cell_id: row.get(col!(CELL_GRANT_COLUMNS, "cell_id")),
        level,
        actor_id: row.get(col!(CELL_GRANT_COLUMNS, "actor_id")),
        role: row.get(col!(CELL_GRANT_COLUMNS, "role")),
        scope_id: row.get(col!(CELL_GRANT_COLUMNS, "scope_id")),
        granted_by: row.get(col!(CELL_GRANT_COLUMNS, "granted_by")),
        created_at: row.get(col!(CELL_GRANT_COLUMNS, "created_at")),
    })
}

/// Insert a grant (or update an existing one's `level` + `granted_by`).
///
/// Upserts when a row already exists for the same `(cell_id, principal)`.
/// Idempotent re-share via UPSERT on the principal's partial unique index.
/// The two principal shapes use different indexes (matching the DDL): the
/// actor arm conflicts on `(cell_id, actor_id)`, the role arm on
/// `(cell_id, role, scope_id)`.
///
/// # Errors
///
/// [`CellError::Db`] on driver / constraint failure; [`CellError::Decode`]
/// if the returned row is malformed.
pub async fn query_cell_grant_create<C: GenericClient + ?Sized>(
    client: &C,
    cell_id: Uuid,
    level: CellGrantLevel,
    principal: &CellGrantPrincipalInput,
    granted_by: Option<Uuid>,
) -> Result<CellGrantRow, CellError> {
    let level = level.as_str();
    let row = match principal {
        CellGrantPrincipalInput::Actor { actor_id } => {
            let sql = format!(
                "INSERT INTO cell_grant (cell_id, level, actor_id, granted_by)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (cell_id, actor_id) WHERE actor_id IS NOT NULL
                 DO UPDATE SET level = EXCLUDED.level, granted_by = EXCLUDED.granted_by
                 RETURNING {cols}",
                cols = grant_columns("cell_grant"),
            );
            client
                .query_one(&sql, &[&cell_id, &level, actor_id, &granted_by])
                .await?
        }
        CellGrantPrincipalInput::Role { role, scope_id } => {
            let sql = format!(
                "INSERT INTO cell_grant (cell_id, level, role, scope_id, granted_by)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (cell_id, role, scope_id) WHERE role IS NOT NULL
                 DO UPDATE SET level = EXCLUDED.level, granted_by = EXCLUDED.granted_by
                 RETURNING {cols}",
                cols = grant_columns("cell_grant"),
            );
            client
                .query_one(&sql, &[&cell_id, &level, role, scope_id, &granted_by])
                .await?
        }
    };
    decode_grant_row(&row)
}

/// Fetch a grant by id.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_grant_get<C: GenericClient + ?Sized>(
    client: &C,
    grant_id: Uuid,
) -> Result<Option<CellGrantRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell_grant WHERE id = $1",
        cols = grant_columns("cell_grant"),
    );
    let row = client.query_opt(&sql, &[&grant_id]).await?;
    row.as_ref().map(decode_grant_row).transpose()
}

/// Delete a grant by id, returning the deleted row (or `None` when no row
/// matched).
///
/// With `expected_level`, only a grant still at that level is deleted — a
/// caller whose decision read the level fences the delete to the row it
/// decided on, so a level change landing in between deletes nothing.
///
/// Returning the row lets the caller audit the principal and level it
/// deleted; `still_admitted` is the caller's level, read again after the
/// delete ([`crate::cell_queries::query_cell_access_for_caller`]).
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_grant_delete<C: GenericClient + ?Sized>(
    client: &C,
    grant_id: Uuid,
    expected_level: Option<CellGrantLevel>,
) -> Result<Option<CellGrantRow>, CellError> {
    let sql = format!(
        "DELETE FROM cell_grant WHERE id = $1 AND ($2::text IS NULL OR level = $2) \
         RETURNING {cols}",
        cols = grant_columns("cell_grant"),
    );
    let level = expected_level.map(CellGrantLevel::as_str);
    let row = client.query_opt(&sql, &[&grant_id, &level]).await?;
    row.as_ref().map(decode_grant_row).transpose()
}

/// List the grants on a cell, oldest first (`created_at`, then `id`).
///
/// What `cell_grant_list` pages; a re-grant updates its row in place and keeps its
/// place. No gate reads it: a cell gate decides on the caller's level, which
/// [`crate::cell_queries::query_cell_for_caller`] answers with the row and
/// [`crate::cell_queries::query_cell_access_for_caller`] without it.
///
/// Up to `limit` (`None` = every grant), after `after`'s position. Each row
/// comes with its own position, what the next cursor carries.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_grant_list_for_cell<C: GenericClient + ?Sized>(
    client: &C,
    cell_id: Uuid,
    limit: Option<i64>,
    after: Option<&ListPagePosition>,
) -> Result<Vec<(CellGrantRow, ListPagePosition)>, CellError> {
    let after_sql = if after.is_some() {
        format!(
            "AND {}",
            list_page_key_after_sql(
                "cell_grant.created_at",
                "cell_grant.id",
                3,
                4,
                ListPageIdKind::Uuid,
                ListPageDirection::Asc,
            )
        )
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT {cols}, {micros} AS page_micros FROM cell_grant WHERE cell_id = $1 {after_sql}
         ORDER BY {order} LIMIT $2",
        cols = grant_columns("cell_grant"),
        micros = list_page_micros_sql("cell_grant"),
        order = list_page_key_order_sql(
            "cell_grant.created_at",
            "cell_grant.id",
            ListPageDirection::Asc
        ),
    );
    let rows = match after {
        None => client.query(&sql, &[&cell_id, &limit]).await?,
        Some(after) => {
            client
                .query(&sql, &[&cell_id, &limit, &after.micros, &after.id])
                .await?
        }
    };
    rows.iter()
        .map(|row| {
            let grant = decode_grant_row(row)?;
            let position = ListPagePosition {
                micros: row.get("page_micros"),
                id: grant.id.to_string(),
            };
            Ok((grant, position))
        })
        .collect()
}

/// Caller-matched grant enrichment across many cells.
///
/// Returns only the grants in `cell_ids` that name `caller` — the
/// actor-shaped grant on its actor, or a role-shaped grant matching one of
/// its `(role, scope_id)` role-grant pairs (a NULL grant scope matches any),
/// the predicate [`cell_grant_admits_caller_sql`] —
/// whatever their level; its admin flag is not consulted. Feeds `cell_list`'s `cell_grants` map on the `shared_with: 'me'`
/// path so the UI can label each shared cell with the caller's own grants.
/// Twin of the TS
/// `query_cell_grants_for_caller_in_cells`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_grants_for_caller_in_cells<C: GenericClient + ?Sized>(
    client: &C,
    cell_ids: &[Uuid],
    caller: &CellCaller<'_>,
) -> Result<Vec<CellGrantRow>, CellError> {
    if cell_ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "WITH {caller_role_grants}
         SELECT {cols} FROM cell_grant g
         WHERE g.cell_id = ANY($1::uuid[])
           AND {grant_admits}
         ORDER BY g.cell_id, g.created_at ASC, g.id ASC",
        caller_role_grants = caller_role_grants_cte("$3", "$4"),
        grant_admits = cell_grant_admits_caller_sql("g", "$2"),
        cols = grant_columns("g"),
    );
    let [_, actor_id, role_grant_roles, role_grant_scope_ids] = caller.sql_params();
    let rows = client
        .query(
            &sql,
            &[&cell_ids, actor_id, role_grant_roles, role_grant_scope_ids],
        )
        .await?;
    rows.iter().map(decode_grant_row).collect()
}
