//! Raw queries against the `cell_proposal` table.
//!
//! Mirrors `fuz_app`'s `db/cell_proposal_queries.ts`. Lock order: a
//! proposal row is taken after its cell's row — every writer locks the cell
//! ([`crate::cell_queries::query_cell_lock_for_write`]) first, so
//! two stagers on one cell, or a stager and a reviewer, take turns there.
//! `ops` round-trips through `ops::text` (the workspace `tokio-postgres` has
//! no `with-serde_json` feature); timestamps project SQL-side as UTC
//! ISO-8601 strings.

use deadpool_postgres::GenericClient;
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns};
use uuid::Uuid;

use serde_json::Value;

use crate::cell_access_sql::{
    CellViewer, CellViewerSqlParams, caller_role_grants_cte, root_reviewer_sql,
};
use crate::cell_proposal_schema::{CellProposalRow, CellProposalState};
use crate::error::CellError;

/// The `cell_proposal` table's columns, in projection order. Twin of
/// `fuz_app`'s `CELL_PROPOSAL_COLUMNS`; the `columns` integration test
/// asserts it names every live column.
pub const CELL_PROPOSAL_COLUMNS: [&str; 10] = [
    "id",
    "cell_id",
    "root_id",
    "created_by",
    "base_revision",
    "revision",
    "ops",
    "state",
    "created_at",
    "updated_at",
];

fn proposal_columns(alias: &str) -> String {
    let timestamps =
        iso8601_timestamp_expr(&CELL_PROPOSAL_COLUMNS, &["created_at", "updated_at"], alias);
    qualify_columns(&CELL_PROPOSAL_COLUMNS, alias, |col| match col {
        "ops" => Some(format!("{alias}.ops::text")),
        _ => timestamps(col),
    })
}

fn decode_proposal_row(row: &tokio_postgres::Row) -> Result<CellProposalRow, CellError> {
    let ops_text: String = row.get(col!(CELL_PROPOSAL_COLUMNS, "ops"));
    // stored as written, each op decoded at replay (a malformed one is that
    // op's conflict there, never a failed read here)
    let ops: Vec<Value> =
        serde_json::from_str(&ops_text).map_err(|source| CellError::DecodeJson {
            column: "ops",
            source,
        })?;
    let state_text: String = row.get(col!(CELL_PROPOSAL_COLUMNS, "state"));
    let state = CellProposalState::from_db(&state_text)
        .ok_or_else(|| CellError::Decode(format!("state: {state_text:?}")))?;
    Ok(CellProposalRow {
        id: row.get(col!(CELL_PROPOSAL_COLUMNS, "id")),
        cell_id: row.get(col!(CELL_PROPOSAL_COLUMNS, "cell_id")),
        root_id: row.get(col!(CELL_PROPOSAL_COLUMNS, "root_id")),
        created_by: row.get(col!(CELL_PROPOSAL_COLUMNS, "created_by")),
        base_revision: row.get(col!(CELL_PROPOSAL_COLUMNS, "base_revision")),
        revision: row.get(col!(CELL_PROPOSAL_COLUMNS, "revision")),
        ops,
        state,
        created_at: row.get(col!(CELL_PROPOSAL_COLUMNS, "created_at")),
        updated_at: row.get(col!(CELL_PROPOSAL_COLUMNS, "updated_at")),
    })
}

fn encode_ops(ops: &[Value]) -> Result<String, CellError> {
    serde_json::to_string(ops).map_err(|e| CellError::Decode(format!("ops encode: {e}")))
}

/// Read a proposal by id, unlocked.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_proposal_get<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<Option<CellProposalRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell_proposal p WHERE p.id = $1",
        cols = proposal_columns("p"),
    );
    let row = client.query_opt(&sql, &[&id]).await?;
    row.as_ref().map(decode_proposal_row).transpose()
}

/// Read a proposal by id `FOR UPDATE` — a decision's or a withdraw's
/// re-read, after its cell's row lock.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_proposal_lock<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<Option<CellProposalRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell_proposal p WHERE p.id = $1 FOR UPDATE",
        cols = proposal_columns("p"),
    );
    let row = client.query_opt(&sql, &[&id]).await?;
    row.as_ref().map(decode_proposal_row).transpose()
}

/// The author's open proposal on a cell, `FOR UPDATE` — what a staging write
/// amends, read after the cell's row lock. Twin of `query_cell_proposal_lock_open`.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_proposal_lock_open<C: GenericClient + ?Sized>(
    client: &C,
    cell_id: Uuid,
    created_by: Uuid,
) -> Result<Option<CellProposalRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell_proposal p
         WHERE p.cell_id = $1 AND p.created_by = $2 AND p.state = 'open'
         FOR UPDATE",
        cols = proposal_columns("p"),
    );
    let row = client.query_opt(&sql, &[&cell_id, &created_by]).await?;
    row.as_ref().map(decode_proposal_row).transpose()
}

/// What [`query_cell_proposal_open`] opens.
#[derive(Debug, Clone, Copy)]
pub struct CellProposalOpen<'a> {
    pub cell_id: Uuid,
    pub root_id: Uuid,
    pub created_by: Uuid,
    pub base_revision: i32,
    /// The proposal's first op.
    pub op: &'a Value,
}

/// Open a proposal holding its first op, at `revision = 0`.
///
/// # Errors
///
/// [`CellError`] on driver / constraint / decode failure — a second open
/// proposal by one author on one cell is the `idx_cell_proposal_open_unique`
/// violation (the cell row lock every stager takes first keeps it from
/// happening).
pub async fn query_cell_proposal_open<C: GenericClient + ?Sized>(
    client: &C,
    input: CellProposalOpen<'_>,
) -> Result<CellProposalRow, CellError> {
    let ops = encode_ops(std::slice::from_ref(input.op))?;
    let sql = format!(
        "INSERT INTO cell_proposal (cell_id, root_id, created_by, base_revision, ops, state)
         VALUES ($1, $2, $3, $4, $5::text::jsonb, 'open')
         RETURNING {cols}",
        cols = proposal_columns("cell_proposal"),
    );
    let row = client
        .query_one(
            &sql,
            &[
                &input.cell_id,
                &input.root_id,
                &input.created_by,
                &input.base_revision,
                &ops,
            ],
        )
        .await?;
    decode_proposal_row(&row)
}

/// Amend an open proposal: replace its `ops` and bump its `revision`.
/// Returns `None` when the proposal is not open.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_proposal_amend<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    ops: &[Value],
) -> Result<Option<CellProposalRow>, CellError> {
    let ops = encode_ops(ops)?;
    let sql = format!(
        "UPDATE cell_proposal SET ops = $2::text::jsonb, revision = revision + 1, updated_at = NOW()
         WHERE id = $1 AND state = 'open'
         RETURNING {cols}",
        cols = proposal_columns("cell_proposal"),
    );
    let row = client.query_opt(&sql, &[&id, &ops]).await?;
    row.as_ref().map(decode_proposal_row).transpose()
}

/// End an open proposal in `state` (`applied`, `rejected`, or
/// `withdrawn`), matching only its author's when `created_by` is given (a
/// withdrawal is the author's alone). Returns `None` when no open proposal
/// matched.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_proposal_end<C: GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
    state: CellProposalState,
    created_by: Option<Uuid>,
) -> Result<Option<CellProposalRow>, CellError> {
    let sql = format!(
        "UPDATE cell_proposal SET state = $2, updated_at = NOW()
         WHERE id = $1 AND state = 'open'
           AND ($3::uuid IS NULL OR created_by = $3::uuid)
         RETURNING {cols}",
        cols = proposal_columns("cell_proposal"),
    );
    let row = client
        .query_opt(&sql, &[&id, &state.as_str(), &created_by])
        .await?;
    row.as_ref().map(decode_proposal_row).transpose()
}

/// The `cell_proposal_list` read.
#[derive(Debug)]
pub struct CellProposalListParams<'a> {
    /// The caller ([`CellViewer::new`]): its own proposals (`actor_id`), and
    /// every one under a root it owns or moderates, are listed; `is_admin`
    /// lists all. Its role grants feed the moderator arm.
    pub viewer: CellViewer<'a>,
    /// The registry's [`RoleRegistry::moderator_roles`](fuz_auth::RoleRegistry::moderator_roles)
    /// — a caller holding one of them scoped to a root lists the proposals
    /// under it. Empty admits no moderator.
    pub moderator_roles: &'a [String],
    pub cell_id: Option<Uuid>,
    pub root_id: Option<Uuid>,
    pub state: CellProposalState,
    pub limit: i64,
    pub offset: i64,
}

/// A page of the proposals the caller may see, oldest first.
///
/// Visible: the caller's own (`created_by`), every proposal under a live
/// root the caller reviews ([`root_reviewer_sql`]: it owns the root's
/// `created_by`, or holds one of `moderator_roles` scoped to the root — a
/// global grant never matches), and every proposal for a global admin. A
/// proposal whose cell is soft-deleted never lists.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_proposal_list<C: GenericClient + ?Sized>(
    client: &C,
    params: &CellProposalListParams<'_>,
) -> Result<Vec<CellProposalRow>, CellError> {
    let sql = format!(
        "WITH {caller_role_grants}
         SELECT {cols} FROM cell_proposal p
         JOIN cell c ON c.id = p.cell_id AND c.deleted_at IS NULL
         WHERE p.state = $1
           AND ($2::uuid IS NULL OR p.cell_id = $2::uuid)
           AND ($3::uuid IS NULL OR p.root_id = $3::uuid)
           AND ($5::bool OR p.created_by = $4::uuid OR EXISTS (
             SELECT 1 FROM cell r
             WHERE r.id = p.root_id AND r.deleted_at IS NULL
               AND {reviewer} IS NOT NULL
           ))
         ORDER BY p.created_at ASC, p.id ASC
         LIMIT $6 OFFSET $7",
        caller_role_grants = caller_role_grants_cte("$8", "$9"),
        reviewer = root_reviewer_sql(
            "r",
            CellViewerSqlParams {
                is_admin: "$5",
                actor_id: "$4",
            },
            "$10",
        ),
        cols = proposal_columns("p"),
    );
    let [is_admin, actor_id, role_grant_roles, role_grant_scope_ids] = params.viewer.sql_params();
    let rows = client
        .query(
            &sql,
            &[
                &params.state.as_str(),
                &params.cell_id,
                &params.root_id,
                actor_id,
                is_admin,
                &params.limit,
                &params.offset,
                role_grant_roles,
                role_grant_scope_ids,
                &params.moderator_roles,
            ],
        )
        .await?;
    rows.iter().map(decode_proposal_row).collect()
}
