//! Cell-field wire + row types.
//!
//! A `cell_field` row is a named relation `(source_id, name) → target_id`
//! — a JSON-object-shaped edge from one cell to another. `(source_id,
//! name)` is unique: re-setting a name overwrites its target. Mirrors the
//! TS `cell_field_action_specs.ts` wire shapes.
//!
//! Wire inputs are strict `Deserialize` structs, as [`crate::cell_schema`]
//! describes. `CellFieldRow` serializes directly to the `CellFieldJson` wire
//! shape (same 4 keys as the TS reference).

use fuz_db::find_page::{FindPageCursorGrammar, FindPageIdKind, FindPageNaturalKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::cell_schema::CellJson;
use crate::json_text::JsonText;

/// Field-name length cap (mirrors the TS `CELL_FIELD_NAME_REGEX` brand
/// `^[a-z][a-z0-9_]{0,63}$`).
///
/// The input structs decode a name as a plain `String`, so the handler
/// enforces the grammar via [`is_valid_field_name`].
pub const CELL_FIELD_NAME_LENGTH_MAX: usize = 64;

/// Whether `name` matches the fuz `snake_case` field-name grammar: a
/// leading lowercase letter, then lowercase alphanumerics / underscores,
/// 1-64 chars total.
#[must_use]
pub fn is_valid_field_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    name.len() <= CELL_FIELD_NAME_LENGTH_MAX
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Decoded `cell_field` row. Serializes to the `CellFieldJson` wire shape.
///
/// `created_at` projects SQL-side as a UTC ISO-8601 string (the workspace
/// `tokio-postgres` has no time-type feature).
#[derive(Debug, Clone, Serialize)]
pub struct CellFieldRow {
    pub source_id: Uuid,
    pub name: String,
    pub target_id: Uuid,
    pub created_at: String,
}

/// The answer of `cell_field_find`. Twin of the TS `CellFieldFindOutput`.
#[derive(Debug, Clone, Serialize)]
pub struct CellFieldFindOutput {
    pub rows: Vec<CellFieldRow>,
    pub next_cursor: Option<String>,
    /// The page's far-end cells, when the input asked `with_cells`. The key is
    /// absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cells: Option<Vec<CellJson<JsonText>>>,
}

/// `cell_field_set` input. UPSERT on `(source_id, name)` — re-issuing the
/// same input updates `target_id` and bumps `created_at`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellFieldSetInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub source_id: Uuid,
    pub name: String,
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub target_id: Uuid,
    /// The revision the caller read the source at; the write is refused when
    /// the source is at another. Absent, it lands at any.
    #[serde(
        default,
        deserialize_with = "crate::cell_schema::deserialize_expected_revision"
    )]
    pub expected_revision: Option<i32>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_field_remove` input. Idempotent: success even when no row matched.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellFieldRemoveInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub source_id: Uuid,
    pub name: String,
    /// The revision the caller read the source at; the write is refused when
    /// the source is at another. Absent, it lands at any.
    #[serde(
        default,
        deserialize_with = "crate::cell_schema::deserialize_expected_revision"
    )]
    pub expected_revision: Option<i32>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// The forward `cell_field_find` cursor grammar (`fuz_db::find_page`): a
/// source's fields in `name` order, bytewise, `v1.field_na.<name>`. The twin's
/// `CELL_FIELD_FIND_FORWARD_CURSOR_GRAMMAR`.
pub const CELL_FIELD_FIND_FORWARD_CURSOR_GRAMMAR: FindPageCursorGrammar =
    FindPageCursorGrammar::natural(&["field_na"], FindPageNaturalKind::Name);

/// The reverse `cell_field_find` cursor grammar.
///
/// The fields pointing at a target, oldest first — the field's `created_at` (which a re-point resets),
/// then its source's id, then its name —
/// `v1.field_ca.<micros>.<source_id>.<name>`, since a field has no id of its
/// own. The twin's `CELL_FIELD_FIND_REVERSE_CURSOR_GRAMMAR`.
pub const CELL_FIELD_FIND_REVERSE_CURSOR_GRAMMAR: FindPageCursorGrammar =
    FindPageCursorGrammar::edge(
        &["field_ca"],
        FindPageIdKind::Uuid,
        FindPageNaturalKind::Name,
    );

/// `cell_field_find` input.
///
/// Exactly one of `source_id` (forward fields) or `target_id` (reverse
/// upfields). `limit` caps either direction (the verb
/// defaults it); `cursor` resumes either direction's keyset page, and
/// `with_cells` answers the page's far-end cells beside it.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CellFieldFindInput {
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub source_id: Option<Uuid>,
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub target_id: Option<Uuid>,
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
    use super::{CELL_FIELD_NAME_LENGTH_MAX, is_valid_field_name};

    #[test]
    fn the_cursor_name_grammar_is_the_field_name_grammar() {
        assert_eq!(
            fuz_db::find_page::FIND_PAGE_NAME_LENGTH_MAX,
            CELL_FIELD_NAME_LENGTH_MAX
        );
        for name in [
            "tags",
            "a",
            "cover_image_2",
            "",
            "2tags",
            "_tags",
            "Tags",
            "a.b",
        ] {
            assert_eq!(
                fuz_db::find_page::FindPageNaturalKind::Name.is_valid(name),
                is_valid_field_name(name),
                "{name}"
            );
        }
    }

    #[test]
    fn field_name_grammar() {
        assert!(is_valid_field_name("tags"));
        assert!(is_valid_field_name("a"));
        assert!(is_valid_field_name("cover_image_2"));
        assert!(is_valid_field_name(&"a".repeat(CELL_FIELD_NAME_LENGTH_MAX)));
        // Empty, leading digit / underscore, uppercase, over-cap, bad chars.
        assert!(!is_valid_field_name(""));
        assert!(!is_valid_field_name("2tags"));
        assert!(!is_valid_field_name("_tags"));
        assert!(!is_valid_field_name("Tags"));
        assert!(!is_valid_field_name("a-b"));
        assert!(!is_valid_field_name(
            &"a".repeat(CELL_FIELD_NAME_LENGTH_MAX + 1)
        ));
    }
}
