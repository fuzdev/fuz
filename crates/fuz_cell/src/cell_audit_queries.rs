//! Audit-log query for the per-cell timeline.
//!
//! Matches `audit_log` rows whose `metadata` jsonb names the cell on any of
//! the keys cell-domain event envelopes use — `cell_id` (cell mutations +
//! grants), `original_id` / `new_id` (clone), `source_id` / `target_id`
//! (field events), `list_id` / `item_id` (item events). Each
//! `metadata @> jsonb_build_object(...)` clause hits `idx_audit_log_metadata`
//! (the `jsonb_path_ops` GIN on `audit_log.metadata`, shipped by `fuz_auth`'s
//! `audit_log_metadata_gin_index` migration); Postgres bitmap-ORs the index
//! scans. Mirrors `fuz_app`'s `db/cell_audit_queries.ts`.

use deadpool_postgres::GenericClient;
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns};
use uuid::Uuid;

use crate::cell_audit_schema::CellAuditEventRow;
use crate::error::CellError;

/// Metadata-jsonb keys cell-domain events use to name the cell.
///
/// These are interpolated directly into `jsonb_build_object('<key>', ...)`
/// (no SQL parameterization), so the list is a frozen const — never
/// caller-controllable. Extending it means extending the audit metadata
/// envelopes too.
const CELL_AUDIT_METADATA_KEYS: &[&str] = &[
    "cell_id",
    "source_id",
    "original_id",
    "new_id",
    "list_id",
    "item_id",
    "target_id",
];

/// The columns the timeline reads: `fuz_auth`'s `AUDIT_LOG_COLUMNS` narrowed
/// to the [`CellAuditEventRow`] fields, in the table const's order (pinned by
/// the `cell_audit_event_columns_pin_to_the_derivation` test). The TS twin
/// reads the whole row; the RPC output carries only these.
const CELL_AUDIT_EVENT_COLUMNS: [&str; 6] = [
    "id",
    "seq",
    "event_type",
    "outcome",
    "actor_id",
    "created_at",
];

/// Fetch one page of the audit rows mentioning `cell_id` on any cell-domain
/// metadata key: newest-first by `seq`, those with `seq < seq_before` when a
/// cursor is given, capped at `limit`.
///
/// `seq_before` is an exclusive keyset cursor, so a caller walks the whole
/// timeline by passing each page's last `seq` as the next cursor. A walk is
/// not a snapshot: a row whose transaction commits after a page covering its
/// `seq` was read is missed by that walk and appears on the next walk from
/// the top.
///
/// # Errors
///
/// [`CellError::Db`] on driver failure.
pub async fn query_audit_log_find_by_cell<C: GenericClient + ?Sized>(
    client: &C,
    cell_id: Uuid,
    seq_before: Option<i64>,
    limit: i64,
) -> Result<Vec<CellAuditEventRow>, CellError> {
    // The cell id is shared across every containment clause, so reuse `$1`
    // rather than allocating a placeholder per key — keeps the param list
    // small and the prepared-statement plan stable.
    let containment = CELL_AUDIT_METADATA_KEYS
        .iter()
        .map(|key| format!("metadata @> jsonb_build_object('{key}', $1::text)"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let cursor = if seq_before.is_some() {
        "AND seq < $3"
    } else {
        ""
    };
    let sql = format!(
        "SELECT {columns}
         FROM audit_log
         WHERE ({containment}) {cursor}
         ORDER BY seq DESC
         LIMIT $2",
        columns = qualify_columns(
            &CELL_AUDIT_EVENT_COLUMNS,
            "audit_log",
            iso8601_timestamp_expr(&CELL_AUDIT_EVENT_COLUMNS, &["created_at"], "audit_log"),
        ),
    );
    let cell_id_text = cell_id.to_string();
    let rows = match &seq_before {
        Some(seq_before) => {
            client
                .query(&sql, &[&cell_id_text, &limit, seq_before])
                .await?
        }
        None => client.query(&sql, &[&cell_id_text, &limit]).await?,
    };
    Ok(rows
        .iter()
        .map(|row| CellAuditEventRow {
            id: row.get(col!(CELL_AUDIT_EVENT_COLUMNS, "id")),
            seq: row.get(col!(CELL_AUDIT_EVENT_COLUMNS, "seq")),
            event_type: row.get(col!(CELL_AUDIT_EVENT_COLUMNS, "event_type")),
            outcome: row.get(col!(CELL_AUDIT_EVENT_COLUMNS, "outcome")),
            actor_id: row.get(col!(CELL_AUDIT_EVENT_COLUMNS, "actor_id")),
            created_at: row.get(col!(CELL_AUDIT_EVENT_COLUMNS, "created_at")),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuz_auth::audit_log_queries::AUDIT_LOG_COLUMNS;
    use fuz_db::omit_columns;

    #[test]
    fn cell_audit_event_columns_pin_to_the_derivation() {
        assert_eq!(
            CELL_AUDIT_EVENT_COLUMNS.to_vec(),
            omit_columns(
                &AUDIT_LOG_COLUMNS,
                &[
                    "account_id",
                    "target_account_id",
                    "target_actor_id",
                    "ip",
                    "metadata"
                ]
            )
        );
    }
}
