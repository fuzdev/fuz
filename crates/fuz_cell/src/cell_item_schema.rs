//! Cell-item wire + row types.
//!
//! A `cell_item` row is one slot of a list, `(list_id, position) →
//! item_id`: a list cell holds its items in `position` order, and the
//! `(list_id, position)` key is the slot. `position` is opaque text (a
//! fractional-indexing key); lex ordering is the contract. The
//! `(list_id, position)` PK enforces one cell per slot but allows the same
//! `item_id` at multiple positions (JSON-array-shaped — ordered multiset).
//! Mirrors the TS `cell_item_action_specs.ts` wire shapes.
//!
//! Wire inputs are strict `Deserialize` structs, as [`crate::cell_schema`]
//! describes. `CellItemRow` serializes directly to the `CellItemJson` wire
//! shape (same 4 keys as the TS reference).

use fuz_db::find_page::{FindPageCursorGrammar, FindPageIdKind, FindPageNaturalKind};
use fuz_sys::fractional_index::FRACTIONAL_INDEX_LENGTH_MAX;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::cell_schema::CellJson;
use crate::json_text::JsonText;

/// Whether `position` matches the base62 fractional-index grammar
/// (`^[0-9A-Za-z]+$`, 1-`FRACTIONAL_INDEX_LENGTH_MAX` chars).
///
/// The cap comes from `fuz_sys::fractional_index`, so this wire check and the
/// generator that produces positions can't drift apart. The input structs
/// decode a position as a plain `String`, so the handler enforces the grammar
/// through this. The no-trailing-`'0'` invariant lives client-side, not on the
/// wire.
#[must_use]
pub fn is_valid_position(position: &str) -> bool {
    !position.is_empty()
        && position.len() <= FRACTIONAL_INDEX_LENGTH_MAX
        && position.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Decoded `cell_item` row. Serializes to the `CellItemJson` wire shape.
///
/// `created_at` projects SQL-side as a UTC ISO-8601 string (the workspace
/// `tokio-postgres` has no time-type feature).
#[derive(Debug, Clone, Serialize)]
pub struct CellItemRow {
    pub list_id: Uuid,
    pub position: String,
    pub item_id: Uuid,
    pub created_at: String,
}

/// The answer of `cell_item_find`. Twin of the TS `CellItemFindOutput`.
#[derive(Debug, Clone, Serialize)]
pub struct CellItemFindOutput {
    pub rows: Vec<CellItemRow>,
    pub next_cursor: Option<String>,
    /// The page's far-end cells, when the input asked `with_cells`. The key is
    /// absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cells: Option<Vec<CellJson<JsonText>>>,
}

/// `cell_item_insert` input. Client computes `position` via
/// `fractional_index_between` before calling. A `(list_id, position)`
/// collision surfaces as `cell_item_position_taken`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellItemInsertInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub list_id: Uuid,
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub item_id: Uuid,
    pub position: String,
    /// The revision the caller read the list at; the write is refused when
    /// the list is at another. Absent, it lands at any.
    #[serde(
        default,
        deserialize_with = "crate::cell_schema::deserialize_expected_revision"
    )]
    pub expected_revision: Option<i32>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_item_move` input. Move within the same list (cross-list moves
/// are a future extension).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellItemMoveInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub list_id: Uuid,
    pub position: String,
    pub new_position: String,
    /// The revision the caller read the list at; the write is refused when
    /// the list is at another. Absent, it lands at any.
    #[serde(
        default,
        deserialize_with = "crate::cell_schema::deserialize_expected_revision"
    )]
    pub expected_revision: Option<i32>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_item_remove` input. Idempotent on the slot key; the item cell is
/// untouched.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellItemRemoveInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub list_id: Uuid,
    pub position: String,
    /// The revision the caller read the list at; the write is refused when
    /// the list is at another. Absent, it lands at any.
    #[serde(
        default,
        deserialize_with = "crate::cell_schema::deserialize_expected_revision"
    )]
    pub expected_revision: Option<i32>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// The forward `cell_item_find` cursor grammar (`fuz_db::find_page`): a
/// list's items in `position` order, bytewise, `v1.item_pa.<position>`. The
/// twin's `CELL_ITEM_FIND_FORWARD_CURSOR_GRAMMAR`.
pub const CELL_ITEM_FIND_FORWARD_CURSOR_GRAMMAR: FindPageCursorGrammar =
    FindPageCursorGrammar::natural(&["item_pa"], FindPageNaturalKind::Position);

/// The reverse `cell_item_find` cursor grammar.
///
/// The rows naming a cell, oldest first — the row's `created_at`, then its
/// list's id, then its position — `v1.item_ca.<micros>.<list_id>.<position>`,
/// since a `cell_item` row has no id of its own. The twin's
/// `CELL_ITEM_FIND_REVERSE_CURSOR_GRAMMAR`.
pub const CELL_ITEM_FIND_REVERSE_CURSOR_GRAMMAR: FindPageCursorGrammar =
    FindPageCursorGrammar::edge(
        &["item_ca"],
        FindPageIdKind::Uuid,
        FindPageNaturalKind::Position,
    );

/// `cell_item_find` input.
///
/// Exactly one of `list_id` (a list's items) or `item_id` (the lists
/// holding a cell). `limit` caps either direction (the verb
/// defaults it); `cursor` resumes either direction's keyset page, and
/// `with_cells` answers the page's far-end cells beside it.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CellItemFindInput {
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub list_id: Option<Uuid>,
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub item_id: Option<Uuid>,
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
            fuz_db::find_page::FIND_PAGE_POSITION_LENGTH_MAX,
            FRACTIONAL_INDEX_LENGTH_MAX
        );
        for position in ["a0", "Zz09", "a-b", "a_b", "a.b", ""] {
            assert_eq!(
                fuz_db::find_page::FindPageNaturalKind::Position.is_valid(position),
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
