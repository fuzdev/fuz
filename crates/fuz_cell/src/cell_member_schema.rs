//! Cell-member wire + row types.
//!
//! A `cell_member` row is list membership `(list_id, position) →
//! member_id`: a list cell holds its members in `position` order, and the
//! `(list_id, position)` key is the slot. `position` is opaque text (a fractional-indexing key); lex
//! ordering is the contract. The `(list_id, position)` PK enforces one
//! cell per slot but allows the same `member_id` at multiple positions
//! (JSON-array-shaped — ordered multiset). Mirrors the TS
//! `cell_member_action_specs.ts` wire shapes.
//!
//! Wire inputs are duck-typed (`serde_json::Value` → local `Deserialize`),
//! matching the rest of the crate. `CellMemberRow` serializes directly to the
//! `CellMemberJson` wire shape (same 4 keys as the TS reference).

use fuz_db::list_page::{ListPageCursorGrammar, ListPageIdKind, ListPageNaturalKind};
use fuz_sys::fractional_index::FRACTIONAL_INDEX_LENGTH_MAX;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Whether `position` matches the base62 fractional-index grammar
/// (`^[0-9A-Za-z]+$`, 1-`FRACTIONAL_INDEX_LENGTH_MAX` chars).
///
/// The cap comes from `fuz_sys::fractional_index`, so this wire check and the
/// generator that produces positions can't drift apart. The wire is duck-typed
/// (no schema layer on the spine), so the handler enforces the grammar here. The
/// no-trailing-`'0'` invariant lives client-side, not on the wire.
#[must_use]
pub fn is_valid_position(position: &str) -> bool {
    !position.is_empty()
        && position.len() <= FRACTIONAL_INDEX_LENGTH_MAX
        && position.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Decoded `cell_member` row. Serializes to the `CellMemberJson` wire shape.
///
/// `created_at` projects SQL-side as a UTC ISO-8601 string (the workspace
/// `tokio-postgres` has no time-type feature).
#[derive(Debug, Clone, Serialize)]
pub struct CellMemberRow {
    pub list_id: Uuid,
    pub position: String,
    pub member_id: Uuid,
    pub created_at: String,
}

/// `cell_member_insert` input. Client computes `position` via
/// `fractional_index_between` before calling. A `(list_id, position)`
/// collision surfaces as `cell_member_position_taken`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellMemberInsertInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub list_id: Uuid,
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub member_id: Uuid,
    pub position: String,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_member_move` input. Move within the same list (cross-list moves
/// are a future extension).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellMemberMoveInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub list_id: Uuid,
    pub position: String,
    pub new_position: String,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_member_remove` input. Idempotent on the slot key; the member cell is
/// untouched.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellMemberRemoveInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub list_id: Uuid,
    pub position: String,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// The forward `cell_member_list` cursor grammar (`fuz_db::list_page`): a
/// list's members in `position` order, bytewise, `v1.member_pa.<position>`. The
/// twin's `CELL_MEMBER_LIST_FORWARD_CURSOR_GRAMMAR`.
pub const CELL_MEMBER_LIST_FORWARD_CURSOR_GRAMMAR: ListPageCursorGrammar =
    ListPageCursorGrammar::natural(&["member_pa"], ListPageNaturalKind::Position);

/// The reverse `cell_member_list` cursor grammar.
///
/// The members naming a cell, oldest first — the member's `created_at`, then
/// its list's id, then its position — `v1.member_ca.<micros>.<list_id>.<position>`, since a member has
/// no id of its own. The twin's `CELL_MEMBER_LIST_REVERSE_CURSOR_GRAMMAR`.
pub const CELL_MEMBER_LIST_REVERSE_CURSOR_GRAMMAR: ListPageCursorGrammar =
    ListPageCursorGrammar::edge(
        &["member_ca"],
        ListPageIdKind::Uuid,
        ListPageNaturalKind::Position,
    );

/// `cell_member_list` input.
///
/// Exactly one of `list_id` (a list's members) or `member_id` (the lists
/// holding a cell). `limit` caps either direction (the verb
/// defaults it); `cursor` resumes either direction's keyset page, and
/// `with_cells` answers the page's far-end cells beside it.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CellMemberListInput {
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub list_id: Option<Uuid>,
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub member_id: Option<Uuid>,
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_int")]
    pub limit: Option<i64>,
    pub with_cells: Option<bool>,
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
    /// The previous page's `next_cursor`, held raw so the handler refuses any
    /// non-cursor with the field's declared reason (`cursor_invalid`), as the
    /// twin's schema does; `null` decodes as absent, the first page. Read
    /// last, as it is the twin's last field.
    pub cursor: Option<Value>,
}

#[cfg(test)]
mod tests {
    use super::{FRACTIONAL_INDEX_LENGTH_MAX, is_valid_position};

    #[test]
    fn the_cursor_position_cap_is_the_fractional_index_cap() {
        assert_eq!(
            fuz_db::list_page::LIST_PAGE_POSITION_LENGTH_MAX,
            FRACTIONAL_INDEX_LENGTH_MAX
        );
        for position in ["a0", "Zz09", "a-b", "a_b", "a.b", ""] {
            assert_eq!(
                fuz_db::list_page::ListPageNaturalKind::Position.is_valid(position),
                is_valid_position(position),
                "{position}"
            );
        }
    }

    #[test]
    fn position_grammar() {
        assert!(is_valid_position("a0"));
        assert!(is_valid_position("Zz09"));
        assert!(is_valid_position("V"));
        assert!(is_valid_position(&"a".repeat(FRACTIONAL_INDEX_LENGTH_MAX)));
        // Empty, non-base62 chars, over-cap.
        assert!(!is_valid_position(""));
        assert!(!is_valid_position("a-b"));
        assert!(!is_valid_position("a_b"));
        assert!(!is_valid_position("a b"));
        assert!(!is_valid_position(
            &"a".repeat(FRACTIONAL_INDEX_LENGTH_MAX + 1)
        ));
    }
}
