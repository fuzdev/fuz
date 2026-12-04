//! Review-decision wire + row types.
//!
//! A `cell_review_decision` row is one reviewer's verdict, append-only: on a
//! contribution's own create review (`proposal_id` `None`, the `cell_review`
//! verb) or on one of its proposals (`cell_proposal_review`). The review
//! outcome a target reaches is computed over its decisions
//! ([`crate::cell_review::cell_review_outcome`] by default). Mirrors the TS
//! `auth/cell_proposal_schema.ts` wire shapes (the list input is
//! `auth/cell_action_specs.ts`'s).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cell_schema::CellReviewVerdict;

/// The most UTF-16 units a review `reason` may carry (the twin's
/// `bounded_string({max: 2000})`), counted before the trim.
pub const CELL_REVIEW_REASON_LENGTH_MAX: usize = 2000;

/// The most decisions one `cell_review_list` page holds. A `limit` past it is
/// `invalid_params`, never clamped.
pub const CELL_REVIEW_LIST_LIMIT_MAX: i64 = 200;

/// The page size a `cell_review_list` call that omits `limit` gets.
pub const CELL_REVIEW_LIST_LIMIT_DEFAULT: i64 = 50;

/// Decoded `cell_review_decision` row. Serializes to the
/// `CellReviewDecisionJson` wire shape.
///
/// `decided_revision` is the cell's `revision` the verdict read for a create
/// decision, the proposal's `revision` for a proposal decision. `decided_by`
/// is a provenance stamp (no FK): it keeps the id it was written with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CellReviewDecisionRow {
    pub id: Uuid,
    pub cell_id: Uuid,
    pub proposal_id: Option<Uuid>,
    pub decided_by: Uuid,
    pub verdict: CellReviewVerdict,
    pub reason: Option<String>,
    pub decided_revision: i32,
    pub created_at: String,
}

/// `cell_review_list` input — a cell's decisions, newest first, paged by
/// `limit` / `offset` as `cell_list` pages. An offset page shifts as new
/// decisions land between calls.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellReviewListInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub cell_id: Uuid,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_int")]
    pub limit: Option<i64>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_int")]
    pub offset: Option<i64>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// Normalize a review `reason`: trimmed, an empty one `None`.
///
/// Trimmed as JS `String.prototype.trim` trims (the twin's set — U+FEFF in, U+0085 out, unlike `str::trim`). The length bound ([`CELL_REVIEW_REASON_LENGTH_MAX`]) is checked on
/// the raw value first, by the handler.
#[must_use]
pub fn normalize_review_reason(reason: Option<&str>) -> Option<String> {
    let trimmed = fuz_http::trim_js_whitespace(reason?);
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::normalize_review_reason;

    #[test]
    fn a_reason_is_trimmed_and_an_empty_one_is_none() {
        assert_eq!(normalize_review_reason(None), None);
        assert_eq!(normalize_review_reason(Some("")), None);
        assert_eq!(normalize_review_reason(Some(" \n\t ")), None);
        assert_eq!(
            normalize_review_reason(Some("  off topic ")).as_deref(),
            Some("off topic")
        );
        // JS trims the BOM and keeps NEL; `str::trim` does the opposite
        assert_eq!(normalize_review_reason(Some("\u{FEFF}")), None);
        assert_eq!(
            normalize_review_reason(Some("\u{FEFF} ok \u{FEFF}")).as_deref(),
            Some("ok")
        );
        assert_eq!(
            normalize_review_reason(Some("\u{85}ok\u{85}")).as_deref(),
            Some("\u{85}ok\u{85}")
        );
    }
}
