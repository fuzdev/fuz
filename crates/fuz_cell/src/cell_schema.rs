//! Cell wire + row types.
//!
//! `CellVisibility` is the coarse access-control axis (peer to
//! `cell_grant`, stored as a top-level `TEXT` column with a `CHECK` — never inside
//! `data`); `kind` is the capability tag, likewise a top-level column
//! (never inside `data`). `CellRow` is the decoded DB row. It doesn't
//! serialize: two of its fields are told only to callers at a level, so the
//! one way onto the wire is [`to_cell_json`], which answers the [`CellJson`]
//! shape (the same keys as the TS reference backend's) with the caller's
//! level applied.
//!
//! Wire inputs are hand-written `Deserialize` structs, one per verb, each
//! denying unknown fields. The `fuz_cell_actions` handlers read them through
//! `fuz_http::parse_strict_params`, which refuses a `null` on any key too, or
//! `fuz_http::parse_strict_params_allowing_null`, which exempts the keys the TS
//! schema declares nullable. The wire contract is the TS
//! `cell_action_specs.ts` schemas, and `fuz_app`'s cross-backend suites run
//! the same cases against both. The content a write carries decodes as
//! [`CellData`], the twin of the TS `CellData` schema.

use std::collections::BTreeMap;

use fuz_db::find_page::{FindPageCursorGrammar, FindPageDirection, FindPageIdKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::cell_access_sql::CellAccess;
use crate::cell_grant_schema::CellGrantRow;
use crate::error::CellError;
use crate::json_text::JsonText;

/// Coarse access-control axis. Serializes to the lowercase wire tokens
/// (`"private"` / `"public"`) the TS `CellVisibility` enum uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CellVisibility {
    Private,
    Public,
}

impl CellVisibility {
    /// The column's literal for this variant, bound as a `text` param.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Public => "public",
        }
    }

    /// Decode the `visibility` column back into the enum.
    /// `None` on an unrecognized literal (a schema/enum drift signal).
    #[must_use]
    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "private" => Some(Self::Private),
            "public" => Some(Self::Public),
            _ => None,
        }
    }
}

/// Field a `cell_find` query orders by.
///
/// The wire carries `order_by` as a string; the `cell_find` handler refuses
/// any value but `created_at` / `updated_at` (the TS schema's `literals`) and
/// maps an absent one to [`Self::CreatedAt`], as the TS backend does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CellFindOrderBy {
    #[default]
    CreatedAt,
    UpdatedAt,
}

impl CellFindOrderBy {
    /// The sort key's SQL over the cell alias `c`: `created_at`, or for
    /// [`Self::UpdatedAt`] the cell's last content write, its creation while that is
    /// NULL — `COALESCE(updated_at, created_at)`, never null, so it holds a
    /// keyset position and a new cell sorts where its creation puts it. Twin
    /// of the TS `cell_find_key_sql`.
    #[must_use]
    pub const fn key_sql(self) -> &'static str {
        match self {
            Self::CreatedAt => "c.created_at",
            Self::UpdatedAt => "COALESCE(c.updated_at, c.created_at)",
        }
    }
}

/// The tag a `cell_find` cursor names (`fuz_db::find_page`).
///
/// `cell_`, then the field's initial, `c` (`created_at`) or `u`
/// (`updated_at`), then the direction's, `d` or `a` — `cell_cd`, `cell_ca`,
/// `cell_ud`, `cell_ua`. A cursor minted under one order is refused under
/// another. Twin of the TS `cell_find_order_tag`.
#[must_use]
pub const fn cell_find_order_tag(
    order_by: CellFindOrderBy,
    direction: FindPageDirection,
) -> &'static str {
    match (order_by, direction) {
        (CellFindOrderBy::CreatedAt, FindPageDirection::Desc) => "cell_cd",
        (CellFindOrderBy::CreatedAt, FindPageDirection::Asc) => "cell_ca",
        (CellFindOrderBy::UpdatedAt, FindPageDirection::Desc) => "cell_ud",
        (CellFindOrderBy::UpdatedAt, FindPageDirection::Asc) => "cell_ua",
    }
}

/// The `cell_find` cursor grammar.
///
/// One tag per order it serves ([`cell_find_order_tag`]), over the cell's
/// UUID. A cursor of the grammar
/// naming another order than the request's is refused by the handler. The
/// twin's `CELL_FIND_CURSOR_GRAMMAR`.
pub const CELL_FIND_CURSOR_GRAMMAR: FindPageCursorGrammar = FindPageCursorGrammar::new(
    &["cell_cd", "cell_ca", "cell_ud", "cell_ua"],
    FindPageIdKind::Uuid,
);

/// Decoded `cell` row.
///
/// Deliberately not `Serialize`: `updated_by` is told only to a caller who
/// edits the cell and `grant_count` only to one who manages it, so a row
/// serialized whole would answer both to anyone. The wire shape is
/// [`CellJson`], made by [`to_cell_json`], which takes the caller's level;
/// server-side code reads the fields directly.
///
/// `D` is how it holds `data`: the parsed tree, or [`JsonText`] from a read
/// that passes `data` on, which costs its bytes where a tree can cost many
/// times that. [`Self::parse_data`] goes from the second to the first.
///
/// Timestamps are ISO-8601 strings produced SQL-side (`to_char(... AT
/// TIME ZONE 'UTC')`) so the wire matches the TS backend without a Rust
/// time-type dependency. `data` round-trips through `data::text` (the
/// workspace `tokio-postgres` has no `with-serde_json` feature).
/// `grant_count` is a correlated-subquery projection, not a column.
#[derive(Debug, Clone)]
pub struct CellRow<D = Value> {
    pub id: Uuid,
    pub data: D,
    /// Capability tag, hoisted out of `data` to a nullable top-level column
    /// (peer to `visibility` / `path`). Fixed at birth — written at INSERT,
    /// carried on no update input. On the wire even when null, so the row
    /// always carries the key. `None` = a typeless cell (pure structural
    /// content, no capability tag).
    pub kind: Option<String>,
    pub visibility: CellVisibility,
    pub path: Option<String>,
    pub refs: Option<Vec<String>>,
    /// Immediate container in the directory tree — nullable FK to `cell.id`.
    /// `None` = a root (no parent). Set at create and
    /// carried on no update input. On the wire even when null.
    pub parent_id: Option<Uuid>,
    /// Governing root of the directory subtree, denormalized for flat-subtree
    /// queries — `root_id = parent.root_id ?? parent.id`, so a root has
    /// `None`. Set at create and carried on no update input. On the wire even
    /// when null.
    pub root_id: Option<Uuid>,
    /// The content version: `0` at birth (a create or a clone), bumped once
    /// by every applied content write — a `cell_update` touching more than
    /// `visibility`, a field write on the cell, an item write under it.
    pub revision: i32,
    pub created_at: String,
    /// When `revision` last moved, `None` at `0`. A delete leaves it.
    pub updated_at: Option<String>,
    pub deleted_at: Option<String>,
    pub created_by: Option<Uuid>,
    /// Who made the last content write. `None` before one, and after a
    /// `query_cell_update` that cleared it. One that left it out keeps the
    /// writer before.
    pub updated_by: Option<Uuid>,
    pub grant_count: i32,
}

impl CellRow<JsonText> {
    /// The row with its `data` parsed.
    ///
    /// # Errors
    ///
    /// [`CellError::DecodeJson`] when `data` doesn't parse.
    pub fn parse_data(self) -> Result<CellRow, CellError> {
        let data = self.data.parse().map_err(|source| CellError::DecodeJson {
            column: "data",
            source,
        })?;
        Ok(CellRow {
            id: self.id,
            data,
            kind: self.kind,
            visibility: self.visibility,
            path: self.path,
            refs: self.refs,
            parent_id: self.parent_id,
            root_id: self.root_id,
            revision: self.revision,
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
            created_by: self.created_by,
            updated_by: self.updated_by,
            grant_count: self.grant_count,
        })
    }
}

/// A cell as the wire carries it, every key present, a null included. Made by
/// [`to_cell_json`] alone. Twin of the TS `CellJson`.
///
/// `D` is the row's: `data` left as [`JsonText`] serializes to the JSON its
/// parsed tree would, but for the order of the keys inside it.
#[derive(Debug, Clone, Serialize)]
pub struct CellJson<D = Value> {
    id: Uuid,
    data: D,
    kind: Option<String>,
    visibility: CellVisibility,
    path: Option<String>,
    refs: Option<Vec<String>>,
    parent_id: Option<Uuid>,
    root_id: Option<Uuid>,
    revision: i32,
    created_at: String,
    updated_at: Option<String>,
    deleted_at: Option<String>,
    created_by: Option<Uuid>,
    updated_by: Option<Uuid>,
    grant_count: Option<i32>,
}

/// A row's [`CellJson`] as a caller at `access` sees it — the one way a
/// [`CellRow`] reaches the wire, since it doesn't serialize.
///
/// `updated_by` is `null` below edit and `grant_count` below manage, so
/// who last edited a cell and how many grants it carries are told only to
/// those who could act on them. `created_by` stays, as the byline. The level
/// is required, so no verb answers a cell without one. Twin of the TS
/// `to_cell_json`; a consumer answering cells of its own projects them through
/// it, with the level [`crate::cell_queries::CellFindRow`] or
/// [`crate::cell_queries::query_cell_for_caller`] reads.
#[must_use]
pub fn to_cell_json<D>(row: CellRow<D>, access: CellAccess) -> CellJson<D> {
    CellJson {
        id: row.id,
        data: row.data,
        kind: row.kind,
        visibility: row.visibility,
        path: row.path,
        refs: row.refs,
        parent_id: row.parent_id,
        root_id: row.root_id,
        revision: row.revision,
        created_at: row.created_at,
        updated_at: row.updated_at,
        deleted_at: row.deleted_at,
        created_by: row.created_by,
        updated_by: if access.edits() { row.updated_by } else { None },
        grant_count: (access == CellAccess::Manage).then_some(row.grant_count),
    }
}

/// The answer of `cell_find`. Twin of the TS `CellFindOutput`.
#[derive(Debug, Clone, Serialize)]
pub struct CellFindOutput {
    pub rows: Vec<CellJson<JsonText>>,
    pub next_cursor: Option<String>,
    /// The grants that admit the caller, keyed by cell id, on a
    /// `shared_with: 'me'` page with rows. The key is absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cell_grants: Option<BTreeMap<Uuid, Vec<CellGrantRow>>>,
}

// -- Cell data --------------------------------------------------------------

/// The fields [`CellData`] types: each optional, a string when present.
const CELL_DATA_STRING_FIELDS: [&str; 2] = ["label", "summary"];

/// Why a JSON value is not [`CellData`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CellDataError {
    /// The value is not a JSON object.
    #[error("cell data must be an object")]
    NotObject,
    /// A typed base field is present with a non-string value.
    #[error("cell data `{field}` must be a string")]
    FieldNotString {
        /// The typed field (`label` / `summary`).
        field: &'static str,
    },
}

/// The cell content a write carries — the twin of `fuz_app`'s `CellData`,
/// `loose_object({label: optional(string), summary: optional(string)})`.
///
/// A JSON object whose `label` and `summary`, when present, are strings; every
/// other key passes through unchecked, as the loose schema admits it. The
/// write inputs (`cell_create.data`, `cell_update.data`,
/// `cell_clone.with_data_patch`) decode through it, so a non-object or a
/// mistyped base field fails the param decode — the generic `invalid params`
/// the twin's schema step answers, ahead of every handler check. A `kind` key is
/// not refused here: the handler refuses it with its own reason
/// (`cell_kind_in_data`), after the auth gates, as the twin does. An own
/// `__proto__` key never reaches it: the dispatcher refuses params holding
/// one at any depth (`fuz_http::ERROR_PARAMS_PROTO_KEY`).
///
/// The read row's [`CellRow::data`] is a bare [`Value`], or its text: it holds
/// what the database does, and only writes are validated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct CellData(Value);

impl CellData {
    /// The data as a JSON value — always a [`Value::Object`].
    #[must_use]
    pub const fn as_value(&self) -> &Value {
        &self.0
    }
}

impl TryFrom<Value> for CellData {
    type Error = CellDataError;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        let Value::Object(map) = &value else {
            return Err(CellDataError::NotObject);
        };
        for field in CELL_DATA_STRING_FIELDS {
            if map.get(field).is_some_and(|v| !v.is_string()) {
                return Err(CellDataError::FieldNotString { field });
            }
        }
        Ok(Self(value))
    }
}

impl<'de> Deserialize<'de> for CellData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(Value::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// What makes a `cell_create` or a `cell_clone` safe to resend: 128 bits the
/// client picks at random, one for each cell it means to make.
///
/// The cell's id is derived from it ([`crate::cell_derived_id`]), so a request
/// resent with the same nonce, by the same actor to the same verb (and of the
/// same original), finds the cell the first one made. It is no secret and no
/// credential. On the wire it is 32 lowercase hex digits and nothing else, as the
/// twin's `CellNonce` schema has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellNonce([u8; 16]);

impl CellNonce {
    /// Parse the wire form. `None` for any other spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let digits: &[u8; 32] = value.as_bytes().try_into().ok()?;
        let mut bytes = [0; 16];
        for (byte, pair) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
            let [high, low] = pair.map(|digit| match digit {
                b'0'..=b'9' => Some(digit - b'0'),
                b'a'..=b'f' => Some(digit - b'a' + 10),
                _ => None,
            });
            *byte = (high? << 4) | low?;
        }
        Some(Self(bytes))
    }

    /// The nonce's 16 bytes.
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for CellNonce {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value)
            .ok_or_else(|| serde::de::Error::custom("a nonce is 32 lowercase hex digits"))
    }
}

// -- Wire inputs ------------------------------------------------------------

/// `cell_create` input. `created_by` is NOT on the wire — stamped from
/// `auth.actor.id`. `path` is admin-only (a present non-null value is
/// gated); `null` / absent collapse to "no path".
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellCreateInput {
    pub data: CellData,
    /// Capability tag, written once into the top-level `cell.kind` column.
    /// Immutable — there is no `kind` on [`CellUpdateInput`]. Non-empty when
    /// present (an empty string is rejected `cell_kind_empty`); `None` / absent
    /// = a typeless cell.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub visibility: Option<CellVisibility>,
    #[serde(default)]
    pub path: Option<String>,
    /// Immediate container — the directory the new cell is created in. `None` /
    /// absent = a root (parentless). The handler resolves `root_id` from it and
    /// gates the create through the parent-aware authorizer; `root_id` is
    /// handler-derived, never caller input.
    #[serde(default, deserialize_with = "fuz_http::deserialize_nullish_wire_uuid")]
    pub parent_id: Option<Uuid>,
    /// Makes the create safe to resend. Absent, the cell gets a random id.
    #[serde(default)]
    pub nonce: Option<CellNonce>,
    /// Acting-actor selector. Read by the dispatcher's authorization phase
    /// (`perform_action`) to resolve the acting actor on multi-actor accounts;
    /// the handler reads `auth.actor.id` off the resolved context and ignores
    /// this field.
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_get` input. `id` OR `path` (id precedence); both absent is an
/// `invalid_params` error.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellGetInput {
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub id: Option<Uuid>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_update` input.
///
/// Tri-state `path`: absent (`None`) keeps the value, `null`
/// (`Some(None)`) clears it, a string (`Some(Some)`) sets it. Any
/// present `path` is admin-only. A present `data` / `visibility`
/// overwrites; absent keeps.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellUpdateInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub cell_id: Uuid,
    #[serde(default)]
    pub data: Option<CellData>,
    #[serde(default)]
    pub visibility: Option<CellVisibility>,
    #[serde(default, deserialize_with = "present")]
    pub path: Option<Option<String>>,
    /// The revision the caller read the cell at; the write is refused when
    /// the cell is at another. Absent, it lands at any.
    #[serde(default, deserialize_with = "deserialize_expected_revision")]
    pub expected_revision: Option<i32>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// A present field's value, `null` included, as `Some`. With `#[serde(default)]`
/// an absent one stays `None`. For a tri-state field, where serde's own
/// `Option<Option<T>>` reads `null` as absent too.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// An `expected_revision` as the TS twin's `optional(CellRevision)` reads it: a
/// wire integer from 0 to `i32::MAX`, the `revision` column's range. `null` and
/// any value outside it are refused. With `#[serde(default)]` an absent one
/// stays `None`.
pub(crate) fn deserialize_expected_revision<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i32>, D::Error> {
    let revision: i32 = fuz_http::deserialize_wire_int(deserializer)?;
    if revision < 0 {
        return Err(serde::de::Error::invalid_value(
            serde::de::Unexpected::Signed(revision.into()),
            &"a revision, 0 or more",
        ));
    }
    Ok(Some(revision))
}

/// `cell_delete` input.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellDeleteInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub cell_id: Uuid,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_clone` input — the original must be view-admitted (404 mask otherwise).
///
/// The clone is owned by the caller and private, whatever the original's
/// `visibility`, and so is each item cell a deep one copies; `path` is always
/// nulled (admin-only paths can't auto-clone). `with_data_patch` shallow-merges over the
/// original's `data` (patch-last); a patch object carrying a `"kind"` key is
/// rejected (kind is the top-level `cell.kind` column, copied verbatim from
/// the original — never `data`). `deep` recurses into `items[]` at depth 1
/// (direct items).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellCloneInput {
    #[serde(deserialize_with = "fuz_http::deserialize_wire_uuid")]
    pub original_id: Uuid,
    #[serde(default)]
    pub deep: Option<bool>,
    #[serde(default)]
    pub with_data_patch: Option<CellData>,
    /// Makes the clone safe to resend. Absent, the new root gets a random id.
    #[serde(default)]
    pub nonce: Option<CellNonce>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
}

/// `cell_find` input. Every dimension optional and AND-combined; a keyset
/// page (`limit`, `cursor`) unless `ids` is given, which is never paged.
///
/// The whole input defaults to empty (the TS schema is `with_default_fn(..., () => ({}))`), so
/// an **absent** params decodes to `CellFindInput::default()`. A wire
/// `null` is refused at the envelope on the classified transports; the
/// unclassified GET query-string path decodes it as `{}` via
/// `fuz_http::parse_strict_params`, the same as absent.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CellFindInput {
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid_vec")]
    pub ids: Option<Vec<Uuid>>,
    pub kind: Option<String>,
    pub visibility: Option<CellVisibility>,
    #[serde(rename = "ref")]
    pub ref_hash: Option<String>,
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub created_by: Option<Uuid>,
    pub path_prefix: Option<String>,
    /// Scope to a directory subtree by governing root (the feed key —
    /// `idx_cell_root`).
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub root_id: Option<Uuid>,
    /// The children of one cell (`cell.parent_id = ?`).
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub parent_id: Option<Uuid>,
    /// Only `"me"` is valid at the wire (the handler rejects anything else as
    /// `invalid_params`, and an unauthenticated caller outright). It narrows to
    /// cells admitting the caller via a `cell_grant` row, excluding the cells
    /// the caller created.
    pub shared_with: Option<String>,
    pub order_by: Option<String>,
    pub order_direction: Option<String>,
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_int")]
    pub limit: Option<i64>,
    #[serde(deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    pub acting: Option<Uuid>,
    /// The previous page's `next_cursor`, held raw so the handler refuses any
    /// non-cursor with the field's declared reason (`cursor_invalid`), as the
    /// twin's schema does; `null` decodes as absent, the first page. Read
    /// last, as it is the twin's last field: a malformed `acting` is refused
    /// in the decode, ahead of it, with no reason.
    pub cursor: Option<Value>,
}

#[cfg(test)]
mod tests {
    use super::{
        CellCloneInput, CellCreateInput, CellData, CellDataError, CellFindInput, CellGetInput,
        CellRow, CellUpdateInput, CellVisibility, to_cell_json,
    };
    use crate::cell_access_sql::CellAccess;
    use crate::json_text::JsonText;
    use serde_json::{Value, json};
    use uuid::Uuid;

    /// Deserialize through the production path — the RPC layer hands the verb
    /// a `serde_json::Value` (`fuz_http::parse_strict_params`), not a string.
    fn parse<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, serde_json::Error> {
        serde_json::from_value(value)
    }

    /// `to_cell_json` answers every `CellJson` key, a null included, with
    /// `updated_by` only at edit and above and `grant_count` only at manage.
    #[test]
    fn to_cell_json_answers_every_key_by_level() {
        let id = Uuid::from_u128(1);
        let author = Uuid::from_u128(2);
        let editor = Uuid::from_u128(3);
        let row = CellRow {
            id,
            data: JsonText::new(r#"{"label": "x"}"#.to_owned()),
            kind: None,
            visibility: CellVisibility::Public,
            path: None,
            refs: None,
            parent_id: None,
            root_id: None,
            revision: 4,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: Some("2026-01-02T00:00:00Z".to_owned()),
            deleted_at: None,
            created_by: Some(author),
            updated_by: Some(editor),
            grant_count: 5,
        };
        let wire = |updated_by: Value, grant_count: Value| {
            json!({
                "id": id,
                "data": {"label": "x"},
                "kind": null,
                "visibility": "public",
                "path": null,
                "refs": null,
                "parent_id": null,
                "root_id": null,
                "revision": 4,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-02T00:00:00Z",
                "deleted_at": null,
                "created_by": author,
                "updated_by": updated_by,
                "grant_count": grant_count,
            })
        };
        for (access, expected) in [
            (CellAccess::Manage, wire(json!(editor), json!(5))),
            (CellAccess::Edit, wire(json!(editor), json!(null))),
            (CellAccess::View, wire(json!(null), json!(null))),
            (CellAccess::None, wire(json!(null), json!(null))),
        ] {
            let text = to_cell_json(row.clone(), access);
            let tree = to_cell_json(row.clone().parse_data().unwrap(), access);
            assert_eq!(json!(text), expected, "{access:?}, its data as text");
            assert_eq!(json!(tree), expected, "{access:?}, its data parsed");
        }
    }

    /// A grammar-valid v4 — the only id shape Postgres ever mints.
    const CELL_ID: &str = "3f8a1c2e-1234-4abc-9def-0123456789ab";

    /// The find pages read an integer as the twin does — every integral
    /// spelling, nothing fractional, nothing past the safe range — and the
    /// relation finds' `limit` too. Decoded from text, since `json!` would
    /// build an integer for `5.0`.
    #[test]
    fn find_pages_read_integral_floats() {
        use crate::cell_field_schema::CellFieldFindInput;
        use crate::cell_item_schema::CellItemFindInput;
        fn find(text: &str) -> Result<CellFindInput, serde_json::Error> {
            serde_json::from_str(text)
        }
        assert_eq!(find(r#"{"limit":5.0}"#).unwrap().limit, Some(5));
        assert_eq!(find(r#"{"limit":-0}"#).unwrap().limit, Some(0));
        assert_eq!(find(r#"{"limit":1e1}"#).unwrap().limit, Some(10));
        for text in [
            r#"{"limit":5.5}"#,
            r#"{"limit":"5"}"#,
            r#"{"limit":null}"#,
            // `offset` is no field: `cell_find` pages by cursor
            r#"{"offset":0}"#,
        ] {
            assert!(find(text).is_err(), "{text}");
        }
        let field: CellFieldFindInput = serde_json::from_str(r#"{"limit":5.0}"#).unwrap();
        assert_eq!(field.limit, Some(5));
        let item: CellItemFindInput = serde_json::from_str(r#"{"limit":5.0}"#).unwrap();
        assert_eq!(item.limit, Some(5));
        assert!(serde_json::from_str::<CellFieldFindInput>(r#"{"limit":5.5}"#).is_err());
        assert!(serde_json::from_str::<CellItemFindInput>(r#"{"limit":5.5}"#).is_err());
    }

    /// The spellings `Uuid::parse_str` accepts and the TS `Uuid` refuses.
    /// Mirrors the `is_valid_uuid` table in `fuz_http::params` — the grammar
    /// these fields decode through — so a widening there fails here too.
    const OFF_GRAMMAR_UUIDS: [&str; 6] = [
        // Hyphenless, braced, and URN spellings of `CELL_ID`.
        "3f8a1c2e12344abc9def0123456789ab",
        "{3f8a1c2e-1234-4abc-9def-0123456789ab}",
        "urn:uuid:3f8a1c2e-1234-4abc-9def-0123456789ab",
        // Version nibble outside `1..=8`, and variant nibble outside `[89ab]`.
        "3f8a1c2e-1234-9abc-9def-0123456789ab",
        "3f8a1c2e-1234-4abc-1def-0123456789ab",
        "not-a-uuid",
    ];

    /// Spellings the grammar takes besides `CELL_ID`, each with the id it
    /// names: an uppercase id, and the max UUID in upper and mixed case
    /// (RFC 9562 §4, as both TS `Uuid`s). Each decodes to the lowercase id,
    /// the TS twins' output.
    const ON_GRAMMAR_UUIDS: [(&str, &str); 3] = [
        (
            "3F8A1C2E-1234-4ABC-9DEF-0123456789AB",
            "3f8a1c2e-1234-4abc-9def-0123456789ab",
        ),
        (
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
        ),
        (
            "ffffffff-FFFF-ffff-FFFF-ffffffffffff",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
        ),
    ];

    #[test]
    fn a_uuid_field_takes_either_case_and_holds_the_lowercase_id() {
        for (raw, canonical) in ON_GRAMMAR_UUIDS {
            let update: CellUpdateInput = parse(json!({"cell_id": raw}))
                .unwrap_or_else(|e| panic!("cell_id {raw} must parse: {e}"));
            assert_eq!(update.cell_id.to_string(), canonical, "cell_id {raw}");
            let get: CellGetInput =
                parse(json!({"id": raw})).unwrap_or_else(|e| panic!("id {raw} must parse: {e}"));
            assert_eq!(
                get.id.map(|id| id.to_string()).as_deref(),
                Some(canonical),
                "id {raw}"
            );
            let input: CellFindInput = parse(json!({"ids": [raw]}))
                .unwrap_or_else(|e| panic!("ids [{raw}] must parse: {e}"));
            assert_eq!(
                input
                    .ids
                    .map(|ids| ids.iter().map(ToString::to_string).collect::<Vec<_>>()),
                Some(vec![canonical.to_owned()]),
                "ids [{raw}]"
            );
        }
    }

    #[test]
    fn a_required_uuid_field_takes_only_the_wire_grammar() {
        assert!(parse::<CellUpdateInput>(json!({"cell_id": CELL_ID})).is_ok());
        for raw in OFF_GRAMMAR_UUIDS {
            assert!(
                parse::<CellUpdateInput>(json!({"cell_id": raw})).is_err(),
                "cell_id {raw} must be refused"
            );
        }
    }

    #[test]
    fn an_optional_uuid_field_takes_only_the_wire_grammar() {
        assert!(parse::<CellGetInput>(json!({"id": CELL_ID})).is_ok());
        assert!(parse::<CellGetInput>(json!({})).is_ok());
        for raw in OFF_GRAMMAR_UUIDS {
            assert!(
                parse::<CellGetInput>(json!({"id": raw})).is_err(),
                "id {raw} must be refused"
            );
        }
    }

    /// The twin's `optional` admits an absent key and nothing else, so an
    /// explicit `null` is refused at the field, not read as "no value" —
    /// independently of `fuz_http`'s pre-decode walk.
    #[test]
    fn an_optional_uuid_field_refuses_an_explicit_null() {
        assert!(parse::<CellGetInput>(json!({"id": Value::Null})).is_err());
        assert!(parse::<CellGetInput>(json!({"acting": Value::Null})).is_err());
        assert!(parse::<CellFindInput>(json!({"ids": Value::Null})).is_err());
    }

    /// `cell_create.parent_id` is `optional(nullable(Uuid))` on the twin — `null` is a
    /// spelling of "a root", not a refusal. The grammar still applies to a
    /// string.
    #[test]
    fn a_nullish_uuid_field_reads_null_as_absent() {
        let input: CellCreateInput = parse(json!({"data": {}, "parent_id": Value::Null}))
            .unwrap_or_else(|e| panic!("nullish parent_id must parse: {e}"));
        assert!(input.parent_id.is_none());
        assert!(parse::<CellCreateInput>(json!({"data": {}, "parent_id": CELL_ID})).is_ok());
        assert!(
            parse::<CellCreateInput>(json!({"data": {}, "parent_id": OFF_GRAMMAR_UUIDS[0]}))
                .is_err()
        );
    }

    #[test]
    fn a_uuid_list_field_holds_every_element_to_the_grammar() {
        assert!(parse::<CellFindInput>(json!({"ids": [CELL_ID, CELL_ID]})).is_ok());
        assert!(parse::<CellFindInput>(json!({"ids": []})).is_ok());
        for raw in OFF_GRAMMAR_UUIDS {
            assert!(
                parse::<CellFindInput>(json!({"ids": [CELL_ID, raw]})).is_err(),
                "ids element {raw} must be refused"
            );
        }
        // A non-string element is refused by the element type, not coerced.
        assert!(parse::<CellFindInput>(json!({"ids": [1]})).is_err());
        assert!(parse::<CellFindInput>(json!({"ids": [Value::Null]})).is_err());
    }

    /// Each content write's `expected_revision` is the twin's
    /// `optional(CellRevision)`: absent, or an integer the `revision` column can
    /// hold. Decoded from text, since `json!` would build an integer for `5.0`.
    #[test]
    fn the_content_writes_read_an_expected_revision_in_the_columns_range() {
        use crate::cell_field_schema::{CellFieldRemoveInput, CellFieldSetInput};
        use crate::cell_item_schema::{
            CellItemInsertInput, CellItemMoveInput, CellItemRemoveInput,
        };

        type Read = fn(&str) -> Result<Option<i32>, serde_json::Error>;
        macro_rules! read {
            ($input:ty) => {
                |text| serde_json::from_str::<$input>(text).map(|input| input.expected_revision)
            };
        }
        let writes: [(&str, Read); 6] = [
            (r#""cell_id":"$ID""#, read!(CellUpdateInput)),
            (
                r#""list_id":"$ID","item_id":"$ID","position":"a""#,
                read!(CellItemInsertInput),
            ),
            (
                r#""list_id":"$ID","position":"a","new_position":"b""#,
                read!(CellItemMoveInput),
            ),
            (
                r#""list_id":"$ID","position":"a""#,
                read!(CellItemRemoveInput),
            ),
            (
                r#""source_id":"$ID","name":"tag","target_id":"$ID""#,
                read!(CellFieldSetInput),
            ),
            (
                r#""source_id":"$ID","name":"tag""#,
                read!(CellFieldRemoveInput),
            ),
        ];
        for (rest, read) in writes {
            let rest = rest.replace("$ID", CELL_ID);
            assert_eq!(read(&format!("{{{rest}}}")).unwrap(), None, "{rest}");
            let sent = |value: &str| read(&format!(r#"{{{rest},"expected_revision":{value}}}"#));
            for (value, revision) in [
                ("0", 0),
                ("-0", 0),
                ("5.0", 5),
                ("1e1", 10),
                ("2147483647", i32::MAX),
            ] {
                assert_eq!(sent(value).unwrap(), Some(revision), "{rest} {value}");
            }
            for value in [
                "null",
                "-1",
                "-2147483648",
                "2147483648",
                "0.5",
                r#""0""#,
                "true",
            ] {
                assert!(sent(value).is_err(), "{rest} {value}");
            }
        }
    }

    /// `nonce` is the twin's `optional(CellNonce)` on both inputs: 32 lowercase
    /// hex digits, and no other spelling of the same bits.
    #[test]
    fn create_and_clone_read_a_nonce_of_32_lowercase_hex_digits() {
        let id = "00000000-0000-4000-8000-000000000001";
        for on_clone in [false, true] {
            let read = |nonce: &str| {
                if on_clone {
                    let text = format!(r#"{{"original_id":"{id}"{nonce}}}"#);
                    serde_json::from_str::<CellCloneInput>(&text).map(|input| input.nonce)
                } else {
                    let text = format!(r#"{{"data":{{}}{nonce}}}"#);
                    serde_json::from_str::<CellCreateInput>(&text).map(|input| input.nonce)
                }
            };
            assert_eq!(read("").unwrap(), None);
            let nonce = read(r#","nonce":"000102030405060708090a0b0c0d0eff""#)
                .unwrap()
                .unwrap();
            assert_eq!(
                nonce.as_bytes(),
                &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 255]
            );
            for malformed in [
                json!(""),
                json!("0".repeat(31)),
                json!("0".repeat(33)),
                json!("0".repeat(64)),
                json!("A".repeat(32)),
                json!("g".repeat(32)),
                json!(format!("{} ", "0".repeat(31))),
                json!(format!("{}\n", "0".repeat(32))),
                json!("é".repeat(16)),
                json!("00010203-0405-4607-8809-0a0b0c0d0eff"),
                json!(0),
                json!([]),
            ] {
                assert!(
                    read(&format!(r#","nonce":{malformed}"#)).is_err(),
                    "{malformed}"
                );
            }
        }
    }

    /// `CellData` is the twin's `loose_object({label: optional(string),
    /// summary: optional(string)})`: an object, its two typed fields strings when present, every
    /// other key passed through.
    #[test]
    fn cell_data_takes_an_object_with_string_base_fields() {
        for ok in [
            json!({}),
            json!({"label": "l", "summary": "s"}),
            json!({"extra": [1, Value::Null], "nested": {"label": 1}}),
        ] {
            let data = CellData::try_from(ok.clone())
                .unwrap_or_else(|e| panic!("{ok} must be cell data: {e}"));
            assert_eq!(data.as_value(), &ok);
        }
        for not_object in [
            json!("not_an_object"),
            json!(42),
            json!(true),
            json!([]),
            Value::Null,
        ] {
            assert_eq!(
                CellData::try_from(not_object),
                Err(CellDataError::NotObject)
            );
        }
        for (bad, field) in [
            (json!({"label": 123}), "label"),
            (json!({"label": Value::Null}), "label"),
            (json!({"summary": []}), "summary"),
            (json!({"label": "l", "summary": false}), "summary"),
        ] {
            assert_eq!(
                CellData::try_from(bad),
                Err(CellDataError::FieldNotString { field })
            );
        }
    }

    /// Every write input decodes its content through `CellData`, so a
    /// mistyped `data` / `with_data_patch` fails the param decode itself.
    #[test]
    fn the_write_inputs_refuse_data_that_is_not_cell_data() {
        for bad in [json!("not_an_object"), json!([1]), json!({"label": 1})] {
            assert!(
                parse::<CellCreateInput>(json!({"data": bad})).is_err(),
                "{bad}"
            );
            assert!(
                parse::<CellUpdateInput>(json!({"cell_id": CELL_ID, "data": bad})).is_err(),
                "{bad}"
            );
            assert!(
                parse::<CellCloneInput>(json!({"original_id": CELL_ID, "with_data_patch": bad}))
                    .is_err(),
                "{bad}"
            );
        }
        let input: CellCreateInput = parse(json!({"data": {"label": "l", "x": 1}}))
            .unwrap_or_else(|e| panic!("cell data must parse: {e}"));
        assert_eq!(input.data.as_value(), &json!({"label": "l", "x": 1}));
        // the optional ones stay optional
        assert!(
            parse::<CellUpdateInput>(json!({"cell_id": CELL_ID}))
                .is_ok_and(|input| input.data.is_none())
        );
        assert!(
            parse::<CellCloneInput>(json!({"original_id": CELL_ID}))
                .is_ok_and(|input| input.with_data_patch.is_none())
        );
    }
}
