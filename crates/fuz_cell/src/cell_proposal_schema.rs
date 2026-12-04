//! Cell-proposal wire + row types.
//!
//! A proposal holds the content writes its author made to an `admitted`
//! contribution that needed review: each content verb stages its op instead
//! of writing the cell, into the author's one open proposal for that cell.
//! The governing root's reviewer admits it (the ops replay on the cell, one
//! `revision` bump) or rejects it; its author may withdraw it. Mirrors the TS
//! `auth/cell_proposal_schema.ts` wire shapes.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::cell_schema::{CellReviewVerdict, CellRevision};

/// The most ops one proposal holds; staging another is
/// `409 cell_proposal_ops_limit`. Twin of the TS `CELL_PROPOSAL_OPS_MAX`.
pub const CELL_PROPOSAL_OPS_MAX: usize = 100;

/// A proposal's lifecycle state — `open` until reviewed (`applied` /
/// `rejected`) or withdrawn by its author. Only `open` takes amends and
/// decisions. Twin of the TS `CellProposalState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CellProposalState {
    Open,
    Applied,
    Rejected,
    Withdrawn,
}

impl CellProposalState {
    /// The `cell_proposal.state` literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Applied => "applied",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
        }
    }

    /// Decode a stored `cell_proposal.state`; `None` for a literal the table
    /// CHECK wouldn't hold.
    #[must_use]
    pub fn from_db(text: &str) -> Option<Self> {
        match text {
            "open" => Some(Self::Open),
            "applied" => Some(Self::Applied),
            "rejected" => Some(Self::Rejected),
            "withdrawn" => Some(Self::Withdrawn),
            _ => None,
        }
    }
}

/// A staged `cell_update`: the new `data`. A visibility change is not
/// content and applies directly; a `path` write is admin-only, and an admin's
/// write never stages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalUpdateOp {
    pub data: Value,
}

/// A staged `cell_field_set` on the proposal's cell (the field's source).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalFieldSetOp {
    pub name: String,
    pub target_id: Uuid,
}

/// A staged `cell_field_delete` on the proposal's cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalFieldDeleteOp {
    pub name: String,
}

/// A staged `cell_item_insert` under the proposal's cell (the item's parent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalItemInsertOp {
    pub position: String,
    pub child_id: Uuid,
}

/// A staged `cell_item_delete` under the proposal's cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalItemDeleteOp {
    pub position: String,
}

/// A staged `cell_item_move` under the proposal's cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalItemMoveOp {
    pub position: String,
    pub new_position: String,
}

/// One staged content write. Twin of the TS `CellProposalOp` union.
///
/// `{op, input}` on the wire and in `cell_proposal.ops`: `op` the verb's
/// method, `input` its validated input less `acting` and the cell id it
/// targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "input", rename_all = "snake_case")]
pub enum CellProposalOp {
    CellUpdate(CellProposalUpdateOp),
    CellFieldSet(CellProposalFieldSetOp),
    CellFieldDelete(CellProposalFieldDeleteOp),
    CellItemInsert(CellProposalItemInsertOp),
    CellItemDelete(CellProposalItemDeleteOp),
    CellItemMove(CellProposalItemMoveOp),
}

impl CellProposalOp {
    /// The verb this op stages.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        match self {
            Self::CellUpdate(_) => "cell_update",
            Self::CellFieldSet(_) => "cell_field_set",
            Self::CellFieldDelete(_) => "cell_field_delete",
            Self::CellItemInsert(_) => "cell_item_insert",
            Self::CellItemDelete(_) => "cell_item_delete",
            Self::CellItemMove(_) => "cell_item_move",
        }
    }
}

/// Decoded `cell_proposal` row. Serializes to the `CellProposalJson` wire
/// shape.
///
/// `root_id` is the cell's governing root, copied at open (the review queue's
/// key). `base_revision` is the cell's `revision` when the proposal opened;
/// `revision` counts its amends (`0` at open). `created_by` is the authoring
/// actor.
///
/// `ops` holds the stored ops as written: each is decoded into a
/// [`CellProposalOp`] at replay, where a malformed one is that op's
/// `cell_proposal_conflict`, never a failed read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CellProposalRow {
    pub id: Uuid,
    pub cell_id: Uuid,
    pub root_id: Uuid,
    pub created_by: Uuid,
    pub base_revision: i32,
    pub revision: i32,
    pub ops: Vec<Value>,
    pub state: CellProposalState,
    pub created_at: String,
    pub updated_at: Option<String>,
}

/// `cell_proposal_list` input — the proposals the caller may see, filtered,
/// oldest first (the review queue's order).
///
/// Paged by `limit` / `offset` (at most `CELL_REVIEW_LIST_LIMIT_MAX`, `CELL_REVIEW_LIST_LIMIT_DEFAULT`
/// when omitted). An offset page shifts as proposals leave the filtered
/// state between calls, so a walk can skip or repeat one. `state` defaults
/// to `open`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalListInput {
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub cell_id: Option<Uuid>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub root_id: Option<Uuid>,
    #[serde(default)]
    pub state: Option<CellProposalState>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_int")]
    pub limit: Option<i64>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_int")]
    pub offset: Option<i64>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_proposal_withdraw` input — the author closes their open proposal.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalWithdrawInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub proposal_id: Uuid,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_proposal_review` input — a reviewer's verdict on an open proposal,
/// bound to the proposal `revision` the reviewer read (`expected_revision`,
/// a [`CellRevision`]).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellProposalReviewInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub proposal_id: Uuid,
    pub verdict: CellReviewVerdict,
    #[serde(deserialize_with = "fuz_http::deserialize_wire_int")]
    pub expected_revision: CellRevision,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::{
        CellProposalFieldSetOp, CellProposalItemMoveOp, CellProposalOp, CellProposalState,
        CellProposalUpdateOp,
    };

    /// The stored and wire op shape is `{op, input}`, `op` the verb's method.
    #[test]
    fn an_op_round_trips_as_op_and_input() {
        let target = Uuid::nil();
        for (op, value) in [
            (
                CellProposalOp::CellUpdate(CellProposalUpdateOp {
                    data: json!({"label": "x"}),
                }),
                json!({"op": "cell_update", "input": {"data": {"label": "x"}}}),
            ),
            (
                CellProposalOp::CellFieldSet(CellProposalFieldSetOp {
                    name: "cover".to_owned(),
                    target_id: target,
                }),
                json!({"op": "cell_field_set", "input": {"name": "cover", "target_id": target}}),
            ),
            (
                CellProposalOp::CellItemMove(CellProposalItemMoveOp {
                    position: "a".to_owned(),
                    new_position: "b".to_owned(),
                }),
                json!({"op": "cell_item_move", "input": {"position": "a", "new_position": "b"}}),
            ),
        ] {
            assert_eq!(serde_json::to_value(&op).unwrap(), value);
            assert_eq!(serde_json::from_value::<CellProposalOp>(value).unwrap(), op);
        }
        assert!(
            serde_json::from_value::<CellProposalOp>(json!({"op": "cell_delete", "input": {}}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<CellProposalOp>(
                json!({"op": "cell_field_delete", "input": {"name": "a", "acting": target}})
            )
            .is_err()
        );
    }

    #[test]
    fn a_state_round_trips_its_literal() {
        for state in [
            CellProposalState::Open,
            CellProposalState::Applied,
            CellProposalState::Rejected,
            CellProposalState::Withdrawn,
        ] {
            assert_eq!(CellProposalState::from_db(state.as_str()), Some(state));
        }
        assert_eq!(CellProposalState::from_db("Open"), None);
    }
}
