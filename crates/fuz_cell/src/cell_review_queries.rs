//! Raw queries against the `cell_review_decision` table.
//!
//! Append-only: an insert and reads, no update path. Mirrors `fuz_app`'s
//! `db/cell_review_decision_queries.ts`. `created_at` projects SQL-side as a UTC
//! ISO-8601 string.

use deadpool_postgres::GenericClient;
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns};
use uuid::Uuid;

use crate::cell_review_schema::CellReviewDecisionRow;
use crate::cell_schema::CellReviewVerdict;
use crate::error::CellError;

/// The `cell_review_decision` table's columns, in projection order. Twin of
/// `fuz_app`'s `CELL_REVIEW_DECISION_COLUMNS`; the `columns` integration test
/// asserts it names every live column.
pub const CELL_REVIEW_DECISION_COLUMNS: [&str; 8] = [
    "id",
    "cell_id",
    "proposal_id",
    "decided_by",
    "verdict",
    "reason",
    "decided_revision",
    "created_at",
];

fn decision_columns(alias: &str) -> String {
    qualify_columns(
        &CELL_REVIEW_DECISION_COLUMNS,
        alias,
        iso8601_timestamp_expr(&CELL_REVIEW_DECISION_COLUMNS, &["created_at"], alias),
    )
}

fn decode_decision_row(row: &tokio_postgres::Row) -> Result<CellReviewDecisionRow, CellError> {
    let verdict_text: String = row.get(col!(CELL_REVIEW_DECISION_COLUMNS, "verdict"));
    let verdict = CellReviewVerdict::from_db(&verdict_text)
        .ok_or_else(|| CellError::Decode(format!("verdict: {verdict_text:?}")))?;
    Ok(CellReviewDecisionRow {
        id: row.get(col!(CELL_REVIEW_DECISION_COLUMNS, "id")),
        cell_id: row.get(col!(CELL_REVIEW_DECISION_COLUMNS, "cell_id")),
        proposal_id: row.get(col!(CELL_REVIEW_DECISION_COLUMNS, "proposal_id")),
        decided_by: row.get(col!(CELL_REVIEW_DECISION_COLUMNS, "decided_by")),
        verdict,
        reason: row.get(col!(CELL_REVIEW_DECISION_COLUMNS, "reason")),
        decided_revision: row.get(col!(CELL_REVIEW_DECISION_COLUMNS, "decided_revision")),
        created_at: row.get(col!(CELL_REVIEW_DECISION_COLUMNS, "created_at")),
    })
}

/// What [`query_cell_review_decision_create`] records.
#[derive(Debug, Clone, Copy)]
pub struct CellReviewDecisionCreate<'a> {
    pub cell_id: Uuid,
    /// `None` = a decision on the cell's own create review.
    pub proposal_id: Option<Uuid>,
    pub decided_by: Uuid,
    pub verdict: CellReviewVerdict,
    pub reason: Option<&'a str>,
    pub decided_revision: i32,
}

/// Record one decision.
///
/// Stamped `created_at = clock_timestamp()`: decisions
/// on a cell are made under its row lock, so the wall clock at insert orders
/// them as the lock did and a new decision sorts last by
/// `(created_at, id)` — a transaction's `NOW()` is its start, which a
/// transaction that waited on the lock may hold from before the decision
/// that held it.
///
/// # Errors
///
/// [`CellError`] on driver / constraint / decode failure.
pub async fn query_cell_review_decision_create<C: GenericClient + ?Sized>(
    client: &C,
    input: CellReviewDecisionCreate<'_>,
) -> Result<CellReviewDecisionRow, CellError> {
    let sql = format!(
        "INSERT INTO cell_review_decision (cell_id, proposal_id, decided_by, verdict, reason, decided_revision, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp())
         RETURNING {cols}",
        cols = decision_columns("cell_review_decision"),
    );
    let row = client
        .query_one(
            &sql,
            &[
                &input.cell_id,
                &input.proposal_id,
                &input.decided_by,
                &input.verdict.as_str(),
                &input.reason,
                &input.decided_revision,
            ],
        )
        .await?;
    decode_decision_row(&row)
}

/// The decisions on one review target at one revision, oldest first.
///
/// The target is a cell's create review (`proposal_id` `None`) or one
/// proposal, at `decided_revision` (its current revision: a decision made on an
/// earlier revision decided content no longer there, so it counts toward
/// nothing).
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_review_decisions_for_target<C: GenericClient + ?Sized>(
    client: &C,
    cell_id: Uuid,
    proposal_id: Option<Uuid>,
    decided_revision: i32,
) -> Result<Vec<CellReviewDecisionRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell_review_decision d
         WHERE d.cell_id = $1 AND d.proposal_id IS NOT DISTINCT FROM $2
           AND d.decided_revision = $3
         ORDER BY d.created_at ASC, d.id ASC",
        cols = decision_columns("d"),
    );
    let rows = client
        .query(&sql, &[&cell_id, &proposal_id, &decided_revision])
        .await?;
    rows.iter().map(decode_decision_row).collect()
}

/// The decisions an outcome is computed from after `decision` was recorded.
///
/// Its target's decisions at its revision
/// ([`query_cell_review_decisions_for_target`]), oldest first, with
/// `decision` itself last whatever the clock gave it.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_review_decisions_ending_with<C: GenericClient + ?Sized>(
    client: &C,
    decision: &CellReviewDecisionRow,
) -> Result<Vec<CellReviewDecisionRow>, CellError> {
    let mut rows = query_cell_review_decisions_for_target(
        client,
        decision.cell_id,
        decision.proposal_id,
        decision.decided_revision,
    )
    .await?;
    rows.retain(|row| row.id != decision.id);
    rows.push(decision.clone());
    Ok(rows)
}

/// A page of a cell's decisions, newest first (`cell_review_list`).
///
/// `author_id` `None` reads every decision (the cell's owner, the root's
/// reviewers); `Some` narrows to decisions on proposals that actor authored.
///
/// # Errors
///
/// [`CellError`] on driver / decode failure.
pub async fn query_cell_review_decision_list<C: GenericClient + ?Sized>(
    client: &C,
    cell_id: Uuid,
    author_id: Option<Uuid>,
    limit: i64,
    offset: i64,
) -> Result<Vec<CellReviewDecisionRow>, CellError> {
    let sql = format!(
        "SELECT {cols} FROM cell_review_decision d
         LEFT JOIN cell_proposal p ON p.id = d.proposal_id
         WHERE d.cell_id = $1 AND ($2::uuid IS NULL OR p.created_by = $2)
         ORDER BY d.created_at DESC, d.id DESC
         LIMIT $3 OFFSET $4",
        cols = decision_columns("d"),
    );
    let rows = client
        .query(&sql, &[&cell_id, &author_id, &limit, &offset])
        .await?;
    rows.iter().map(decode_decision_row).collect()
}
