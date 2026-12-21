//! Raw queries against the `cell_member` table.
//!
//! Mirrors `fuz_app`'s `db/cell_member_queries.ts`. `insert` throws the
//! underlying `23505` on a `(list_id, position)` collision (the handler
//! translates it to `cell_member_position_taken`); `move` is an UPDATE on the
//! PK with the same collision shape, filtered to slots whose member cell the
//! [`CellCaller`] may view. `remove` returns the removed row so the
//! handler can audit `member_id` without a pre-fetch. Reads JOIN `cell` on
//! the far endpoint with `deleted_at IS NULL` so members dangling off a
//! soft-deleted cell don't surface, and apply [`can_view_cell_sql`] to it for
//! the [`CellCaller`] — before `LIMIT`, so a page is up to `limit` edges whose
//! far end the caller can view.
//!
//! `created_at` projects SQL-side as a UTC ISO-8601 string (the workspace
//! `tokio-postgres` has no time-type feature).

use deadpool_postgres::GenericClient;
use fuz_db::list_page::{
    ListPageDirection, ListPageNaturalColumns, ListPageNaturalParams, ListPageNaturalPosition,
    ListPagePosition, list_page_key_micros_sql, list_page_natural_after_sql,
    list_page_natural_order_sql,
};
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns};
use uuid::Uuid;

use crate::cell_access_sql::{
    CellCaller, CellCallerSqlParams, caller_role_grants_cte, can_view_cell_sql,
};
use crate::cell_member_schema::CellMemberRow;
use crate::error::CellError;

/// The `cell_member` table's columns, in projection order.
///
/// `member_columns` projects them in this order and `decode_member_row`
/// reads them positionally. Twin of `fuz_app`'s `CELL_MEMBER_COLUMNS`; the
/// PG-gated `columns` integration test asserts it names every live column.
pub const CELL_MEMBER_COLUMNS: [&str; 4] = ["list_id", "position", "member_id", "created_at"];

/// The 4-column `CellMemberRow` projection (decoded positionally by
/// [`decode_member_row`]): [`CELL_MEMBER_COLUMNS`] qualified by `alias`.
/// `alias` qualifies the row — the table name (`"cell_member"`) for
/// `RETURNING`, the join alias (`"m"`) for list reads.
fn member_columns(alias: &str) -> String {
    qualify_columns(
        &CELL_MEMBER_COLUMNS,
        alias,
        iso8601_timestamp_expr(&CELL_MEMBER_COLUMNS, &["created_at"], alias),
    )
}

/// Decode the [`member_columns`] projection positionally.
fn decode_member_row(row: &tokio_postgres::Row) -> CellMemberRow {
    CellMemberRow {
        list_id: row.get(col!(CELL_MEMBER_COLUMNS, "list_id")),
        position: row.get(col!(CELL_MEMBER_COLUMNS, "position")),
        member_id: row.get(col!(CELL_MEMBER_COLUMNS, "member_id")),
        created_at: row.get(col!(CELL_MEMBER_COLUMNS, "created_at")),
    }
}

/// Insert one member row at the caller-supplied `position`.
///
/// # Errors
///
/// [`CellError::Db`] on driver / constraint failure — a `(list_id,
/// position)` collision is a Postgres `23505` the handler detects via
/// [`fuz_db::is_pg_unique_violation`] and surfaces as
/// `cell_member_position_taken`.
pub async fn query_cell_member_insert<C: GenericClient + ?Sized>(
    client: &C,
    list_id: Uuid,
    position: &str,
    member_id: Uuid,
) -> Result<CellMemberRow, CellError> {
    let sql = format!(
        "INSERT INTO cell_member (list_id, position, member_id)
         VALUES ($1, $2, $3)
         RETURNING {cols}",
        cols = member_columns("cell_member"),
    );
    let row = client
        .query_one(&sql, &[&list_id, &position, &member_id])
        .await?;
    Ok(decode_member_row(&row))
}

/// Move a member from `position_old` to `position_new` (same list), when
/// its member cell is live and `caller` may view it.
///
/// The move reaches exactly the slots [`query_cell_member_list_for_list`]
/// shows `caller`: the member cell's liveness and [`can_view_cell_sql`] sit in the
/// one `UPDATE`, so a slot whose member cell is hidden or soft-deleted matches no
/// row and answers `None`, as an empty slot does. Being one statement is
/// the point — no row matched means no collision is ever tried, so moving a
/// hidden slot onto an occupied `position_new` is `None` too, never the
/// `23505` a visible slot gets. The list-edit gate is the caller's
/// responsibility.
///
/// Returns `None` when no slot the caller may move sits at `position_old`
/// (empty, raced with a deleter, or its member cell hidden or gone).
///
/// # Errors
///
/// [`CellError::Db`] on driver / constraint failure — a collision with an
/// existing row at `position_new` is a `23505` surfaced as
/// `cell_member_position_taken`. The occupant need not be visible: a unique
/// slot key refuses any occupied key.
pub async fn query_cell_member_move<C: GenericClient + ?Sized>(
    client: &C,
    caller: &CellCaller<'_>,
    list_id: Uuid,
    position_old: &str,
    position_new: &str,
) -> Result<Option<CellMemberRow>, CellError> {
    let sql = format!(
        "WITH {caller_role_grants}
         UPDATE cell_member SET position = $3
         WHERE list_id = $1 AND position = $2
           AND EXISTS (
             SELECT 1 FROM cell c
             WHERE c.id = cell_member.member_id
               AND c.deleted_at IS NULL
               AND {can_view}
           )
         RETURNING {cols}",
        caller_role_grants = caller_role_grants_cte("$6", "$7"),
        can_view = can_view_cell_sql(
            "c",
            CellCallerSqlParams {
                is_admin: "$4",
                actor_id: "$5",
            }
        ),
        cols = member_columns("cell_member"),
    );
    let [is_admin, actor_id, roles, scope_ids] = caller.sql_params();
    let row = client
        .query_opt(
            &sql,
            &[
                &list_id,
                &position_old,
                &position_new,
                is_admin,
                actor_id,
                roles,
                scope_ids,
            ],
        )
        .await?;
    Ok(row.as_ref().map(decode_member_row))
}

/// Remove one member row by `(list_id, position)`, returning the removed
/// row (or `None` when nothing matched — idempotent remove).
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_cell_member_remove<C: GenericClient + ?Sized>(
    client: &C,
    list_id: Uuid,
    position: &str,
) -> Result<Option<CellMemberRow>, CellError> {
    let sql = format!(
        "DELETE FROM cell_member WHERE list_id = $1 AND position = $2 RETURNING {cols}",
        cols = member_columns("cell_member"),
    );
    let row = client.query_opt(&sql, &[&list_id, &position]).await?;
    Ok(row.as_ref().map(decode_member_row))
}

/// Forward members list (a list's members), ordered by `position` bytewise.
///
/// The column is `COLLATE "C"` (the order a fractional index needs, whatever
/// the database's collation), so the primary key serves the order and the
/// cursor's comparison.
///
/// Up to `limit` (`None` = unbounded) members whose member cell is live and one
/// `caller` may view; `position_after` (cursor — rows whose `position` sorts
/// after it) pages on. The list-view gate is the caller's responsibility.
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_cell_member_list_for_list<C: GenericClient + ?Sized>(
    client: &C,
    caller: &CellCaller<'_>,
    list_id: Uuid,
    limit: Option<i64>,
    position_after: Option<&str>,
) -> Result<Vec<CellMemberRow>, CellError> {
    let sql = format!(
        "WITH {caller_role_grants}
         SELECT {cols} FROM cell_member m
         JOIN cell c ON c.id = m.member_id
         WHERE m.list_id = $1
           AND c.deleted_at IS NULL
           AND {can_view}
           AND ($3::text IS NULL OR m.position > $3)
         ORDER BY m.position ASC
         LIMIT $2",
        caller_role_grants = caller_role_grants_cte("$6", "$7"),
        can_view = can_view_cell_sql(
            "c",
            CellCallerSqlParams {
                is_admin: "$4",
                actor_id: "$5",
            }
        ),
        cols = member_columns("m"),
    );
    let [is_admin, actor_id, roles, scope_ids] = caller.sql_params();
    let rows = client
        .query(
            &sql,
            &[
                &list_id,
                &limit,
                &position_after,
                is_admin,
                actor_id,
                roles,
                scope_ids,
            ],
        )
        .await?;
    Ok(rows.iter().map(decode_member_row).collect())
}

/// Reverse members list (the lists holding a cell), oldest member first.
///
/// The member row's `created_at`, then its list's id, then its position
/// bytewise — the order the `member_ca` cursor
/// ([`crate::cell_member_schema::CELL_MEMBER_LIST_REVERSE_CURSOR_GRAMMAR`]) pages.
///
/// Up to `limit` (`None` = unbounded) members whose list is live and one
/// `caller` may view — filtered before the limit, so lists the caller can't
/// see never crowd out ones it can. `after` (its edge the member's `created_at`
/// micros and list id, its key the position) pages on. Each row comes with
/// its own position, what the next cursor carries. The gate on viewing the member cell is the
/// caller's responsibility.
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_cell_member_list_for_member<C: GenericClient + ?Sized>(
    client: &C,
    caller: &CellCaller<'_>,
    member_id: Uuid,
    limit: Option<i64>,
    after: Option<&ListPageNaturalPosition>,
) -> Result<Vec<(CellMemberRow, ListPageNaturalPosition)>, CellError> {
    // an edge position binds its micros and id; one without (a forward key)
    // pages from the start, which no caller passes
    let after = after.and_then(|a| a.edge.as_ref().map(|edge| (edge, a.key.as_str())));
    let after_sql = if after.is_some() {
        format!(
            "AND {}",
            list_page_natural_after_sql(
                ListPageNaturalColumns {
                    edge: Some(("m.created_at", "m.list_id")),
                    key: "m.position",
                },
                ListPageNaturalParams {
                    edge: Some((7, 8)),
                    key: 9,
                },
                ListPageDirection::Asc,
            )
        )
    } else {
        String::new()
    };
    let sql = format!(
        "WITH {caller_role_grants}
         SELECT {cols}, {micros} AS page_micros FROM cell_member m
         JOIN cell p ON p.id = m.list_id
         WHERE m.member_id = $1
           AND p.deleted_at IS NULL
           AND {can_view}
           {after_sql}
         ORDER BY {order}
         LIMIT $2",
        caller_role_grants = caller_role_grants_cte("$5", "$6"),
        can_view = can_view_cell_sql(
            "p",
            CellCallerSqlParams {
                is_admin: "$3",
                actor_id: "$4",
            }
        ),
        cols = member_columns("m"),
        micros = list_page_key_micros_sql("m.created_at"),
        order = list_page_natural_order_sql(
            "m.created_at",
            "m.list_id",
            "m.position",
            ListPageDirection::Asc
        ),
    );
    let [is_admin, actor_id, roles, scope_ids] = caller.sql_params();
    let rows = match after {
        None => {
            client
                .query(
                    &sql,
                    &[&member_id, &limit, is_admin, actor_id, roles, scope_ids],
                )
                .await?
        }
        Some((edge, position)) => {
            client
                .query(
                    &sql,
                    &[
                        &member_id,
                        &limit,
                        is_admin,
                        actor_id,
                        roles,
                        scope_ids,
                        &edge.micros,
                        &edge.id,
                        &position,
                    ],
                )
                .await?
        }
    };
    Ok(rows
        .iter()
        .map(|row| {
            let item = decode_member_row(row);
            let position = ListPageNaturalPosition {
                edge: Some(ListPagePosition {
                    micros: row.get("page_micros"),
                    id: item.list_id.to_string(),
                }),
                key: item.position.clone(),
            };
            (item, position)
        })
        .collect())
}
