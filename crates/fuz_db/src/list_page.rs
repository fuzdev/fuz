//! Keyset list paging — one page shape for every growing list.
//!
//! A paged list verb takes `{limit?, cursor?}` and answers `{items,
//! next_cursor}`, newest first: `ORDER BY created_at DESC, id DESC`, each page
//! after the last row of the one before. Unlike an offset, a row inserted or
//! deleted between two fetches doesn't shift the next page, and a page costs
//! the same at any depth.
//!
//! The cursor is server-minted and opaque by contract: `v1.<micros>.<id>`, the
//! last row's `created_at` in microseconds since the epoch and its id, in the
//! canonical form of the table's id kind ([`ListPageIdKind`]): a UUID for most
//! tables, a 64-hex digest for `auth_session`. A verb parses only its own
//! kind, so another table's cursor is malformed there. Wire
//! timestamps are second precision and ids are random, so a client can't build
//! a position from what it sees. A cursor is a position only: authorization
//! stays in each query's `WHERE`, so a forged one reads nothing the caller
//! couldn't page to. A malformed cursor is refused at params validation
//! ([`ListPageCursor`]'s `Deserialize`).
//!
//! The SQL spells the row-value comparison `(created_at, id) < ($1, $2)` out as
//! `created_at < $1 OR (created_at = $1 AND id < $2)`, which pglet runs (it has
//! no row-value comparison) and a `(created_at, id)` index still serves; the
//! microseconds are minted and decoded with integer arithmetic, exact on every
//! engine.
//!
//! Twin of `fuz_app`'s `db/list_page.ts`: the cursor grammar, the SQL, and the
//! page shape are the same. The TS twin selects the microseconds as text, since
//! its drivers may read an `int8` as a float; here they decode as `i64`.

use bytes::BytesMut;
use serde::{Deserialize, Deserializer, Serialize};
use tokio_postgres::types::{FromSql, IsNull, ToSql, Type, to_sql_checked};
use uuid::Uuid;

/// The cursor format's version, its first segment.
pub const LIST_PAGE_CURSOR_VERSION: &str = "v1";

/// The longest `v1` cursor over a UUID id: `v1.`, 18 digits, `.`, and a
/// 36-character id.
pub const LIST_PAGE_CURSOR_LENGTH_MAX: usize = 58;

/// The longest `v1` cursor over a digest id: `v1.`, 18 digits, `.`, and a
/// 64-character id.
pub const LIST_PAGE_HASH_CURSOR_LENGTH_MAX: usize = 86;

/// The most digits a cursor's microseconds take: every such number fits an
/// `i64`.
const MICROS_DIGITS_MAX: usize = 18;

/// The kind of id a paged table keys its rows by, which fixes the cursor's id
/// grammar and the SQL type the id binds as. The twin's `ListPageIdKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListPageIdKind {
    /// A UUID, canonical lowercase hyphenated (`8-4-4-4-12`), bound as `uuid`.
    Uuid,
    /// A 64-character lowercase hex digest (a session's token hash), bound as
    /// `text`.
    Hash,
}

impl ListPageIdKind {
    /// The SQL type a cursor's id binds as.
    #[must_use]
    pub const fn sql_type(self) -> &'static str {
        match self {
            Self::Uuid => "uuid",
            Self::Hash => "text",
        }
    }

    /// The longest `v1` cursor over this kind.
    #[must_use]
    pub const fn cursor_length_max(self) -> usize {
        match self {
            Self::Uuid => LIST_PAGE_CURSOR_LENGTH_MAX,
            Self::Hash => LIST_PAGE_HASH_CURSOR_LENGTH_MAX,
        }
    }
}

/// A paged table's id type: its kind, and its canonical text form both ways.
pub trait ListPageId: Sized {
    /// The id's kind.
    const KIND: ListPageIdKind;

    /// Read an id in its canonical form, or `None` for any other text.
    fn parse_canonical(id: &str) -> Option<Self>;

    /// The id's canonical form.
    fn to_canonical(&self) -> String;
}

impl ListPageId for Uuid {
    const KIND: ListPageIdKind = ListPageIdKind::Uuid;

    fn parse_canonical(id: &str) -> Option<Self> {
        if is_canonical_uuid(id) {
            Self::parse_str(id).ok()
        } else {
            None
        }
    }

    fn to_canonical(&self) -> String {
        self.hyphenated().to_string()
    }
}

/// A 64-character lowercase hex digest id, as `auth_session.id` holds; it
/// binds and decodes as `text`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListPageHashId(pub String);

impl ListPageId for ListPageHashId {
    const KIND: ListPageIdKind = ListPageIdKind::Hash;

    fn parse_canonical(id: &str) -> Option<Self> {
        (id.len() == 64 && id.bytes().all(is_lower_hex)).then(|| Self(id.to_owned()))
    }

    fn to_canonical(&self) -> String {
        self.0.clone()
    }
}

impl ToSql for ListPageHashId {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        self.0.to_sql(ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        <String as ToSql>::accepts(ty)
    }

    to_sql_checked!();
}

impl<'a> FromSql<'a> for ListPageHashId {
    fn from_sql(
        ty: &Type,
        raw: &'a [u8],
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        String::from_sql(ty, raw).map(Self)
    }

    fn accepts(ty: &Type) -> bool {
        <String as FromSql>::accepts(ty)
    }
}

/// A position in a list: a row's `created_at` in microseconds since the epoch,
/// and its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPagePosition<Id = Uuid> {
    pub micros: i64,
    pub id: Id,
}

impl<Id: ListPageId> ListPagePosition<Id> {
    /// Mint the cursor for this position.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{LIST_PAGE_CURSOR_VERSION}.{}.{}",
            self.micros,
            self.id.to_canonical()
        )
    }

    /// Read a cursor's position, or `None` when it isn't a `v1` cursor over
    /// `Id`: the version, the microseconds (a non-negative decimal integer of
    /// at most 18 digits, no leading zero), and the id in its kind's canonical
    /// form — the TS twin's `LIST_PAGE_CURSOR_REGEX` and
    /// `LIST_PAGE_HASH_CURSOR_REGEX`.
    #[must_use]
    pub fn parse(cursor: &str) -> Option<Self> {
        if cursor.len() > Id::KIND.cursor_length_max() {
            return None;
        }
        let mut parts = cursor.split('.');
        let (Some(version), Some(micros), Some(id), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        if version != LIST_PAGE_CURSOR_VERSION || !is_canonical_micros(micros) {
            return None;
        }
        Some(Self {
            micros: micros.parse().ok()?,
            id: Id::parse_canonical(id)?,
        })
    }
}

/// `0`, or 1 to 18 digits with no leading zero.
fn is_canonical_micros(micros: &str) -> bool {
    let bytes = micros.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MICROS_DIGITS_MAX
        && bytes.iter().all(u8::is_ascii_digit)
        && (bytes[0] != b'0' || bytes.len() == 1)
}

/// The canonical lowercase hyphenated form, `8-4-4-4-12`.
fn is_canonical_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => is_lower_hex(b),
        })
}

/// `0`–`9` or `a`–`f`.
const fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
}

/// A list page's cursor on the wire: a [`ListPagePosition`] that deserializes
/// only from a well-formed cursor, so a malformed one is refused at params
/// validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPageCursor<Id = Uuid>(pub ListPagePosition<Id>);

impl<'de, Id: ListPageId> Deserialize<'de> for ListPageCursor<Id> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let cursor = String::deserialize(deserializer)?;
        ListPagePosition::parse(&cursor)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("malformed list page cursor"))
    }
}

/// A page of a list: up to `limit` items, and the cursor for the next page,
/// `null` on the last. The twin's `list_page_output`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// The column a paged query selects: the row's `created_at` in microseconds
/// since the epoch, a `bigint`.
#[must_use]
pub fn list_page_micros_sql(alias: &str) -> String {
    format!("(extract(epoch FROM {alias}.created_at) * 1000000)::bigint")
}

/// The page order: newest first, the id breaking ties.
#[must_use]
pub fn list_page_order_sql(alias: &str) -> String {
    format!("{alias}.created_at DESC, {alias}.id DESC")
}

/// The predicate admitting the rows after a position in
/// [`list_page_order_sql`]'s order, its `micros` bound to `$micros_param` (an
/// `i64`) and its `id` to `$id_param`, cast to `id_kind`'s SQL type.
#[must_use]
pub fn list_page_after_sql(
    alias: &str,
    micros_param: usize,
    id_param: usize,
    id_kind: ListPageIdKind,
) -> String {
    let at = format!(
        "('1970-01-01T00:00:00Z'::timestamptz + ${micros_param}::bigint * interval '1 microsecond')"
    );
    let id_type = id_kind.sql_type();
    format!(
        "({alias}.created_at < {at} OR ({alias}.created_at = {at} AND {alias}.id < ${id_param}::{id_type}))"
    )
}

/// Build a page from the rows a query read with `LIMIT limit + 1`, each with
/// its position: the first `limit` become the items, and a row past them means
/// there's a next page, which starts after the last item.
#[must_use]
pub fn to_list_page<T, Id: ListPageId>(
    rows: Vec<(T, ListPagePosition<Id>)>,
    limit: usize,
) -> ListPage<T> {
    let more = rows.len() > limit;
    let mut items = Vec::with_capacity(rows.len().min(limit));
    let mut last = None;
    for (item, position) in rows.into_iter().take(limit) {
        items.push(item);
        last = Some(position);
    }
    ListPage {
        items,
        next_cursor: last.filter(|_| more).map(|p| p.encode()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0b1e9c3a-5d7f-4e21-9a6b-3c8d2f4e5a10";
    const HASH: &str = "4f2a9c0e7b1d3856a0c4e9f17b2d6a83c5e0f9a1b7d4c2e8f6a3b0d9c1e5f702";

    fn uuid_cursor(cursor: &str) -> Option<ListPagePosition> {
        ListPagePosition::parse(cursor)
    }

    fn hash_cursor(cursor: &str) -> Option<ListPagePosition<ListPageHashId>> {
        ListPagePosition::parse(cursor)
    }

    #[test]
    fn a_cursor_round_trips_its_position() {
        for micros in [0, 1_767_225_600_000_001, 999_999_999_999_999_999] {
            let position = ListPagePosition {
                micros,
                id: Uuid::parse_str(ID).unwrap(),
            };
            assert_eq!(uuid_cursor(&position.encode()), Some(position));
            let position = ListPagePosition {
                micros,
                id: ListPageHashId(HASH.to_owned()),
            };
            assert_eq!(hash_cursor(&position.encode()), Some(position));
        }
        let longest = ListPagePosition {
            micros: 999_999_999_999_999_999,
            id: Uuid::parse_str(ID).unwrap(),
        };
        assert_eq!(longest.encode().len(), LIST_PAGE_CURSOR_LENGTH_MAX);
        let longest = ListPagePosition {
            micros: 999_999_999_999_999_999,
            id: ListPageHashId(HASH.to_owned()),
        };
        assert_eq!(longest.encode().len(), LIST_PAGE_HASH_CURSOR_LENGTH_MAX);
    }

    /// The TS twin's `list_page.test.ts` cases, word for word.
    #[test]
    fn a_malformed_cursor_reads_as_none() {
        let upper = ID.to_uppercase();
        let simple = ID.replace('-', "");
        for cursor in [
            String::new(),
            "v1".to_owned(),
            format!("v1.1.{ID}."),
            format!("v2.1.{ID}"),
            format!("V1.1.{ID}"),
            format!("v1..{ID}"),
            format!("v1.01.{ID}"),
            format!("v1.-1.{ID}"),
            format!("v1.+1.{ID}"),
            format!("v1.1e3.{ID}"),
            format!("v1.1000000000000000000.{ID}"),
            format!("v1.1.{upper}"),
            format!("v1.1.{simple}"),
            format!("v1.1.{{{ID}}}"),
            format!("v1.1.{ID} "),
            format!(" v1.1.{ID}"),
            format!("v1.1.{ID}\n"),
        ] {
            assert_eq!(uuid_cursor(&cursor), None, "{cursor:?}");
        }
    }

    /// The TS twin's hash-cursor cases, word for word: each kind refuses the
    /// other's ids.
    #[test]
    fn a_malformed_hash_cursor_reads_as_none() {
        let upper = HASH.to_uppercase();
        let short = &HASH[1..];
        for cursor in [
            format!("v1.1.{ID}"),
            format!("v1.1.{upper}"),
            format!("v1.1.{short}"),
            format!("v1.1.{HASH}0"),
            format!("v1.01.{HASH}"),
            format!("v2.1.{HASH}"),
            format!("v1.1.{HASH} "),
        ] {
            assert_eq!(hash_cursor(&cursor), None, "{cursor:?}");
        }
        assert_eq!(uuid_cursor(&format!("v1.1.{HASH}")), None);
    }

    #[test]
    fn a_malformed_cursor_is_refused_at_deserialize() {
        let ok: ListPageCursor =
            serde_json::from_value(serde_json::json!(format!("v1.2.{ID}"))).unwrap();
        assert_eq!(ok.0.micros, 2);
        assert!(serde_json::from_value::<ListPageCursor>(serde_json::json!("v1.2.x")).is_err());
        assert!(serde_json::from_value::<ListPageCursor>(serde_json::json!(2)).is_err());
        let ok: ListPageCursor<ListPageHashId> =
            serde_json::from_value(serde_json::json!(format!("v1.2.{HASH}"))).unwrap();
        assert_eq!(ok.0.id.0, HASH);
        assert!(
            serde_json::from_value::<ListPageCursor<ListPageHashId>>(serde_json::json!(format!(
                "v1.2.{ID}"
            )))
            .is_err()
        );
    }

    #[test]
    fn a_page_takes_limit_rows_and_a_cursor_only_when_a_row_is_past_them() {
        let id = Uuid::parse_str(ID).unwrap();
        let rows = || {
            [3, 2, 1]
                .map(|n| (n, ListPagePosition { micros: n, id }))
                .to_vec()
        };
        assert_eq!(
            to_list_page(rows(), 2),
            ListPage {
                items: vec![3, 2],
                next_cursor: Some(format!("v1.2.{ID}"))
            }
        );
        assert_eq!(
            to_list_page(rows(), 3),
            ListPage {
                items: vec![3, 2, 1],
                next_cursor: None
            }
        );
        assert_eq!(
            to_list_page(Vec::<(i64, ListPagePosition)>::new(), 3),
            ListPage {
                items: vec![],
                next_cursor: None
            }
        );
    }
}
