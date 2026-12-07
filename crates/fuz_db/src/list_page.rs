//! Keyset list paging — one page shape for every growing list.
//!
//! A paged list verb takes `{limit?, cursor?}` and answers `{items,
//! next_cursor}`, newest first: `ORDER BY created_at DESC, id DESC`, each page
//! after the last row of the one before. Unlike an offset, a row inserted or
//! deleted between two fetches doesn't shift the next page, and a page costs
//! the same at any depth.
//!
//! The cursor is server-minted and opaque by contract: `v1.<micros>.<id>`, the
//! last row's `created_at` in microseconds since the epoch and its id. Wire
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

use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

/// The cursor format's version, its first segment.
pub const LIST_PAGE_CURSOR_VERSION: &str = "v1";

/// The longest `v1` cursor: `v1.`, 18 digits, `.`, and a 36-character id.
pub const LIST_PAGE_CURSOR_LENGTH_MAX: usize = 58;

/// The most digits a cursor's microseconds take: every such number fits an
/// `i64`.
const MICROS_DIGITS_MAX: usize = 18;

/// A position in a list: a row's `created_at` in microseconds since the epoch,
/// and its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPagePosition {
    pub micros: i64,
    pub id: Uuid,
}

impl ListPagePosition {
    /// Mint the cursor for this position.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{LIST_PAGE_CURSOR_VERSION}.{}.{}",
            self.micros,
            self.id.hyphenated()
        )
    }

    /// Read a cursor's position, or `None` when it isn't a `v1` cursor: the
    /// version, the microseconds (a non-negative decimal integer of at most 18
    /// digits, no leading zero), and the id in its canonical lowercase
    /// hyphenated form — the TS twin's `LIST_PAGE_CURSOR_REGEX`.
    #[must_use]
    pub fn parse(cursor: &str) -> Option<Self> {
        if cursor.len() > LIST_PAGE_CURSOR_LENGTH_MAX {
            return None;
        }
        let mut parts = cursor.split('.');
        let (Some(version), Some(micros), Some(id), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        if version != LIST_PAGE_CURSOR_VERSION
            || !is_canonical_micros(micros)
            || !is_canonical_uuid(id)
        {
            return None;
        }
        Some(Self {
            micros: micros.parse().ok()?,
            id: Uuid::parse_str(id).ok()?,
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
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// A list page's cursor on the wire: a [`ListPagePosition`] that deserializes
/// only from a well-formed cursor, so a malformed one is refused at params
/// validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPageCursor(pub ListPagePosition);

impl<'de> Deserialize<'de> for ListPageCursor {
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
/// `i64`) and its `id` to `$id_param`.
#[must_use]
pub fn list_page_after_sql(alias: &str, micros_param: usize, id_param: usize) -> String {
    let at = format!(
        "('1970-01-01T00:00:00Z'::timestamptz + ${micros_param}::bigint * interval '1 microsecond')"
    );
    format!(
        "({alias}.created_at < {at} OR ({alias}.created_at = {at} AND {alias}.id < ${id_param}::uuid))"
    )
}

/// Build a page from the rows a query read with `LIMIT limit + 1`, each with
/// its position: the first `limit` become the items, and a row past them means
/// there's a next page, which starts after the last item.
#[must_use]
pub fn to_list_page<T>(rows: Vec<(T, ListPagePosition)>, limit: usize) -> ListPage<T> {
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

    #[test]
    fn a_cursor_round_trips_its_position() {
        for micros in [0, 1_767_225_600_000_001, 999_999_999_999_999_999] {
            let position = ListPagePosition {
                micros,
                id: Uuid::parse_str(ID).unwrap(),
            };
            assert_eq!(ListPagePosition::parse(&position.encode()), Some(position));
        }
        let longest = ListPagePosition {
            micros: 999_999_999_999_999_999,
            id: Uuid::parse_str(ID).unwrap(),
        };
        assert_eq!(longest.encode().len(), LIST_PAGE_CURSOR_LENGTH_MAX);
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
            assert_eq!(ListPagePosition::parse(&cursor), None, "{cursor:?}");
        }
    }

    #[test]
    fn a_malformed_cursor_is_refused_at_deserialize() {
        let ok: ListPageCursor =
            serde_json::from_value(serde_json::json!(format!("v1.2.{ID}"))).unwrap();
        assert_eq!(ok.0.micros, 2);
        assert!(serde_json::from_value::<ListPageCursor>(serde_json::json!("v1.2.x")).is_err());
        assert!(serde_json::from_value::<ListPageCursor>(serde_json::json!(2)).is_err());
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
