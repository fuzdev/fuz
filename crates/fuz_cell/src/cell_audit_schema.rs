//! Cell-audit wire + row types for the per-cell timeline.
//!
//! Mirrors the TS `cell_audit_action_specs.ts`. The wire row is
//! **narrower** than the full `audit_log` event: `account_id` /
//! `target_account_id` / `target_actor_id` / `ip` / `metadata` are
//! deliberately dropped. The timeline reveals who touched the cell, to a
//! global admin alone; it has no need for the actor↔account join or
//! collaborator IPs (admins reach the full surface via the admin audit
//! verbs).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The most events one `cell_audit_find` page holds (mirrors the TS
/// `CELL_AUDIT_FIND_LIMIT_MAX`). A `limit` past it is `invalid_params`, never
/// clamped.
pub const CELL_AUDIT_FIND_LIMIT_MAX: i64 = 200;

/// The page size a `cell_audit_find` call that omits `limit` gets (mirrors
/// the TS `CELL_AUDIT_FIND_LIMIT_DEFAULT`).
pub const CELL_AUDIT_FIND_LIMIT_DEFAULT: i64 = 50;

/// `cell_audit_find` input.
///
/// A page is the newest events with `seq < seq_before` (every event when
/// `seq_before` is absent), up to `limit`. There is no cursor out: a caller
/// pages on by passing the last event's `seq` as the next `seq_before`, so
/// rows written after the first page can't push older ones out of reach.
/// Both numbers are optional, not nullable — an explicit `null` is refused,
/// as is a fraction or a value past `Number.MAX_SAFE_INTEGER`; the range
/// checks (`limit` in `1..=CELL_AUDIT_FIND_LIMIT_MAX`, `seq_before` at least
/// 1) are the handler's.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellAuditFindInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub cell_id: Uuid,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_int")]
    pub seq_before: Option<i64>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_int")]
    pub limit: Option<i64>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// One narrowed cell-audit row. Serializes to the `CellAuditEventJson`
/// wire shape (6 keys). `created_at` projects SQL-side as a UTC ISO-8601
/// string.
#[derive(Debug, Clone, Serialize)]
pub struct CellAuditEventRow {
    pub id: Uuid,
    pub seq: i64,
    pub event_type: String,
    pub outcome: String,
    pub actor_id: Option<Uuid>,
    pub created_at: String,
}

#[cfg(test)]
mod tests {
    use super::CellAuditFindInput;

    fn parse(text: &str) -> Result<CellAuditFindInput, serde_json::Error> {
        serde_json::from_str(text)
    }

    const CELL_ID: &str = "3f8a1c2e-1234-4abc-9def-0123456789ab";

    /// The cursor and the page size are optional integers, not nullable: an
    /// absent key is `None`, an integral float reads as its integer, and a
    /// `null`, a fraction, a string, a value past `Number.MAX_SAFE_INTEGER`, or
    /// an unknown key is refused at decode. The range checks are the handler's.
    #[test]
    fn decodes_the_cursor_and_the_page_size() {
        let input = parse(&format!(r#"{{"cell_id":"{CELL_ID}"}}"#)).unwrap();
        assert_eq!((input.seq_before, input.limit), (None, None));
        let input = parse(&format!(
            r#"{{"cell_id":"{CELL_ID}","seq_before":7.0,"limit":2e1}}"#
        ))
        .unwrap();
        assert_eq!((input.seq_before, input.limit), (Some(7), Some(20)));
        for tail in [
            r#""seq_before":null"#,
            r#""limit":null"#,
            r#""seq_before":1.5"#,
            r#""limit":"5""#,
            r#""seq_before":9007199254740992"#,
            r#""before":5"#,
            r#""offset":0"#,
        ] {
            let text = format!(r#"{{"cell_id":"{CELL_ID}",{tail}}}"#);
            assert!(parse(&text).is_err(), "{text}");
        }
    }
}
