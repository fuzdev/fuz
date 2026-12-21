//! Keyset list paging — one page shape for every growing list.
//!
//! A paged list verb takes `{limit?, cursor?}` and answers `{items,
//! next_cursor}`, newest first: `ORDER BY created_at DESC, id DESC`, each page
//! after the last row of the one before. Unlike an offset, a row inserted or
//! deleted between two fetches doesn't shift the next page.
//!
//! The cursor is server-minted and opaque by contract:
//! `v1.<tag>.<micros>.<id>`. The tag names the list and the order the page is
//! in, `<list>_<order>` (`invite_cd`, `cell_ua`), the order its sort field's
//! initial and its direction's (`cd` for `created_at` newest first); the
//! micros are the last row's sort key in microseconds since the epoch, within
//! zero through [`LIST_PAGE_MICROS_MAX`] (9999-12-31); the id is the last
//! row's, in the canonical form of the table's id kind ([`ListPageIdKind`]): a
//! UUID for most tables, a 64-hex digest for `auth_session`. Each list
//! declares its tags and id kind in a [`ListPageCursorGrammar`] and reads only
//! its own, so no list's cursor is well-formed on another: tags are unique
//! across lists (the list-paging census holds it). Wire timestamps are second
//! precision and ids are random, so a client can't build a position from what
//! it sees. A cursor is a position only: authorization stays in each query's
//! `WHERE`, so a forged one reads nothing the caller couldn't page to. A
//! malformed cursor is refused at params validation; a list ordered more than
//! one way refuses a cursor of another of its orders in its handler.
//!
//! The SQL spells the row-value comparison `(created_at, id) < ($1, $2)` out as
//! `created_at < $1 OR (created_at = $1 AND id < $2)`, which pglet runs (it has
//! no row-value comparison) and a `(created_at, id)` index still serves; the
//! microseconds are minted and decoded with integer arithmetic, exact on every
//! engine. The position's id binds as text and is cast to the kind's type in
//! the SQL, so one position type serves every kind. The `list_page_key_*`
//! builders take the sort key as an expression and the direction, for a list
//! ordered by another timestamp (`COALESCE(updated_at, created_at)`) or oldest
//! first.
//!
//! Twin of `fuz_app`'s `db/list_page.ts`: the cursor grammar, the SQL, and the
//! page shape are the same. The TS twin selects the microseconds as text, since
//! its drivers may read an `int8` as a float; here they decode as `i64`.

use serde::Serialize;
use thiserror::Error;

/// The cursor format's version, its first segment.
pub const LIST_PAGE_CURSOR_VERSION: &str = "v1";

/// The largest micros a cursor carries: 9999-12-31T23:59:59.999999Z.
///
/// The last instant an ISO 8601 year of four digits names. A larger one is refused at
/// parse, before it reaches a timestamp the engine may not hold, and a row
/// past it can't mint a cursor ([`ListPagePosition::encode`]). The twin's
/// `LIST_PAGE_MICROS_MAX`.
pub const LIST_PAGE_MICROS_MAX: i64 = 253_402_300_799_999_999;

/// The most digits a cursor's micros take, [`LIST_PAGE_MICROS_MAX`]'s.
const MICROS_DIGITS_MAX: usize = 18;

/// The kind of id a paged table keys its rows by, which fixes the cursor's id
/// grammar and the SQL type the id is cast to. The twin's `ListPageIdKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListPageIdKind {
    /// A UUID, canonical lowercase hyphenated (`8-4-4-4-12`), cast to `uuid`.
    Uuid,
    /// A 64-character lowercase hex digest (a session's token hash), compared
    /// as `text`.
    Hash,
}

impl ListPageIdKind {
    /// The cast a cursor's id, bound as text, takes in the after-predicate.
    #[must_use]
    pub const fn sql_cast(self) -> &'static str {
        match self {
            Self::Uuid => "::text::uuid",
            Self::Hash => "::text",
        }
    }

    /// The length of an id of this kind.
    #[must_use]
    pub const fn id_length(self) -> usize {
        match self {
            Self::Uuid => 36,
            Self::Hash => 64,
        }
    }

    /// Whether `id` is this kind's canonical form.
    #[must_use]
    pub fn is_canonical(self, id: &str) -> bool {
        match self {
            Self::Uuid => is_canonical_uuid(id),
            Self::Hash => id.len() == 64 && id.bytes().all(is_lower_hex),
        }
    }
}

/// A list's cursor grammar: the tags it mints, one per order it serves, and
/// its id kind. A cursor is well-formed on the list only when it names one of
/// these tags. The twin's `ListPageCursorGrammar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPageCursorGrammar {
    pub tags: &'static [&'static str],
    pub id_kind: ListPageIdKind,
}

impl ListPageCursorGrammar {
    /// A grammar over `tags`, each on the tag grammar: the list's name, `_`,
    /// and the order's two letters (`[a-z]+_[a-z]{2}`, the twin's
    /// `LIST_PAGE_CURSOR_TAG_REGEX`).
    ///
    /// # Panics
    ///
    /// When `tags` is empty or a tag is off the tag grammar — at compile time
    /// for a grammar declared as a `const`.
    #[must_use]
    pub const fn new(tags: &'static [&'static str], id_kind: ListPageIdKind) -> Self {
        assert!(!tags.is_empty(), "a list page cursor grammar names no tag");
        let mut i = 0;
        while i < tags.len() {
            assert!(
                is_cursor_tag(tags[i]),
                "a list page cursor tag is off the tag grammar"
            );
            i += 1;
        }
        Self { tags, id_kind }
    }

    /// The longest cursor of this list: `v1.`, its longest tag, `.`, 18
    /// digits, `.`, and the id (96 for a session's digest under
    /// `session_cd`). The twin's `list_page_cursor_length_max`.
    #[must_use]
    pub fn length_max(&self) -> usize {
        let tag = self.tags.iter().map(|t| t.len()).max().unwrap_or(0);
        LIST_PAGE_CURSOR_VERSION.len()
            + 1
            + tag
            + 1
            + MICROS_DIGITS_MAX
            + 1
            + self.id_kind.id_length()
    }

    /// Read a cursor of this list: the tag it names, one of the grammar's, and
    /// its position — or `None` when it names no tag of the list, its micros
    /// are off the grammar or past [`LIST_PAGE_MICROS_MAX`], or its id isn't
    /// the kind's canonical form. The twin's `parse_list_page_cursor`.
    #[must_use]
    pub fn parse(&self, cursor: &str) -> Option<(&'static str, ListPagePosition)> {
        if cursor.len() > self.length_max() {
            return None;
        }
        let mut parts = cursor.split('.');
        let (Some(version), Some(tag), Some(micros), Some(id), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return None;
        };
        if version != LIST_PAGE_CURSOR_VERSION
            || !is_canonical_micros(micros)
            || !self.id_kind.is_canonical(id)
        {
            return None;
        }
        let tag = self.tags.iter().copied().find(|t| *t == tag)?;
        let micros: i64 = micros.parse().ok()?;
        if micros > LIST_PAGE_MICROS_MAX {
            return None;
        }
        Some((
            tag,
            ListPagePosition {
                micros,
                id: id.to_owned(),
            },
        ))
    }
}

/// `[a-z]+_[a-z]{2}`.
const fn is_cursor_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    let n = bytes.len();
    if n < 4 || bytes[n - 3] != b'_' {
        return false;
    }
    let mut i = 0;
    while i < n {
        if i != n - 3 && !bytes[i].is_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

/// A list row whose sort key is outside the cursor range.
///
/// Before 1970 or past 9999, reachable only by data written by hand: no cursor
/// could carry it back, so the page fails loudly rather than end early or
/// repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("a list row's sort key is outside the cursor range: {micros} microseconds")]
pub struct ListPageOutOfRange {
    pub micros: i64,
}

/// Why a paged list query failed: the driver, or a next row no cursor can
/// carry ([`ListPageOutOfRange`]).
#[derive(Debug, Error)]
pub enum ListPageQueryError {
    #[error("list page query failed")]
    Postgres(#[from] tokio_postgres::Error),
    #[error(transparent)]
    OutOfRange(#[from] ListPageOutOfRange),
}

/// A page order's direction: [`Self::Desc`], newest first (the default every
/// list pages in), or [`Self::Asc`]. The twin's `ListPageDirection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListPageDirection {
    Asc,
    #[default]
    Desc,
}

impl ListPageDirection {
    /// The SQL keyword.
    #[must_use]
    pub const fn sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }

    /// The comparison admitting the rows after a position in this direction.
    const fn after_op(self) -> &'static str {
        match self {
            Self::Asc => ">",
            Self::Desc => "<",
        }
    }
}

/// A position in a list: a row's `created_at` in microseconds since the epoch,
/// and its id in its kind's canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPagePosition {
    pub micros: i64,
    pub id: String,
}

impl ListPagePosition {
    /// Mint the cursor for this position under `tag`, or `None` when its
    /// micros are outside zero through [`LIST_PAGE_MICROS_MAX`]. The twin's
    /// `encode_list_page_cursor`.
    #[must_use]
    pub fn encode(&self, tag: &str) -> Option<String> {
        (0..=LIST_PAGE_MICROS_MAX).contains(&self.micros).then(|| {
            format!(
                "{LIST_PAGE_CURSOR_VERSION}.{tag}.{}.{}",
                self.micros, self.id
            )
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

/// A page of a list: up to `limit` items, and the cursor for the next page,
/// `null` on the last. The twin's `list_page_output`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// The column a paged query selects over a sort key: the key, a
/// `timestamptz` expression, in microseconds since the epoch, a `bigint`.
#[must_use]
pub fn list_page_key_micros_sql(key: &str) -> String {
    format!("(extract(epoch FROM {key}) * 1000000)::bigint")
}

/// The column a paged query selects: the row's `created_at` in microseconds
/// since the epoch, a `bigint`.
#[must_use]
pub fn list_page_micros_sql(alias: &str) -> String {
    list_page_key_micros_sql(&format!("{alias}.created_at"))
}

/// A page order over a sort key, the id breaking ties in the same direction.
#[must_use]
pub fn list_page_key_order_sql(key: &str, id: &str, direction: ListPageDirection) -> String {
    let dir = direction.sql();
    format!("{key} {dir}, {id} {dir}")
}

/// The page order: newest first, the id breaking ties.
#[must_use]
pub fn list_page_order_sql(alias: &str) -> String {
    list_page_key_order_sql(
        &format!("{alias}.created_at"),
        &format!("{alias}.id"),
        ListPageDirection::Desc,
    )
}

/// The predicate admitting the rows after a position in
/// [`list_page_key_order_sql`]'s order over the same key, id, and direction.
///
/// Its `micros` binds to `$micros_param` (an `i64`) and its `id` to
/// `$id_param` (text, cast to `id_kind`'s type).
#[must_use]
pub fn list_page_key_after_sql(
    key: &str,
    id: &str,
    micros_param: usize,
    id_param: usize,
    id_kind: ListPageIdKind,
    direction: ListPageDirection,
) -> String {
    let at = format!(
        "('1970-01-01T00:00:00Z'::timestamptz + ${micros_param}::bigint * interval '1 microsecond')"
    );
    let cast = id_kind.sql_cast();
    let op = direction.after_op();
    format!("({key} {op} {at} OR ({key} = {at} AND {id} {op} ${id_param}{cast}))")
}

/// The predicate admitting the rows after a position in
/// [`list_page_order_sql`]'s order, its `micros` bound to `$micros_param` (an
/// `i64`) and its `id` to `$id_param` (text, cast to `id_kind`'s type).
#[must_use]
pub fn list_page_after_sql(
    alias: &str,
    micros_param: usize,
    id_param: usize,
    id_kind: ListPageIdKind,
) -> String {
    list_page_key_after_sql(
        &format!("{alias}.created_at"),
        &format!("{alias}.id"),
        micros_param,
        id_param,
        id_kind,
        ListPageDirection::Desc,
    )
}

/// Build a page from the rows a query read with `LIMIT limit + 1`.
///
/// Each row comes with its position: the first `limit` become the items, and a row past them means
/// there's a next page, which starts after the last item, its cursor naming
/// `tag`. The twin's `to_list_page`.
///
/// # Errors
///
/// [`ListPageOutOfRange`] when the next cursor's row is outside the cursor
/// range ([`ListPagePosition::encode`]).
pub fn to_list_page<T>(
    rows: Vec<(T, ListPagePosition)>,
    limit: usize,
    tag: &str,
) -> Result<ListPage<T>, ListPageOutOfRange> {
    let more = rows.len() > limit;
    let mut items = Vec::with_capacity(rows.len().min(limit));
    let mut last = None;
    for (item, position) in rows.into_iter().take(limit) {
        items.push(item);
        last = Some(position);
    }
    let next_cursor = match last.filter(|_| more) {
        None => None,
        Some(p) => Some(
            p.encode(tag)
                .ok_or(ListPageOutOfRange { micros: p.micros })?,
        ),
    };
    Ok(ListPage { items, next_cursor })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0b1e9c3a-5d7f-4e21-9a6b-3c8d2f4e5a10";
    const HASH: &str = "4f2a9c0e7b1d3856a0c4e9f17b2d6a83c5e0f9a1b7d4c2e8f6a3b0d9c1e5f702";
    const GIZMO: ListPageCursorGrammar =
        ListPageCursorGrammar::new(&["gizmo_cd"], ListPageIdKind::Uuid);
    const SESSION: ListPageCursorGrammar =
        ListPageCursorGrammar::new(&["session_cd"], ListPageIdKind::Hash);

    fn at(micros: i64, id: &str) -> ListPagePosition {
        ListPagePosition {
            micros,
            id: id.to_owned(),
        }
    }

    #[test]
    fn the_longest_cursor_of_a_list_is_its_cap() {
        let longest = at(LIST_PAGE_MICROS_MAX, ID).encode("gizmo_cd").unwrap();
        assert_eq!(longest.len(), GIZMO.length_max());
        assert_eq!(
            GIZMO.parse(&longest),
            Some(("gizmo_cd", at(LIST_PAGE_MICROS_MAX, ID)))
        );
        assert_eq!(SESSION.length_max(), 97);
        let session = at(LIST_PAGE_MICROS_MAX, HASH).encode("session_cd").unwrap();
        assert_eq!(session.len(), SESSION.length_max());
        assert_eq!(GIZMO.parse(&session), None, "another list's cursor");
    }

    #[test]
    fn a_position_outside_the_range_mints_no_cursor() {
        for micros in [-1, LIST_PAGE_MICROS_MAX + 1, i64::MAX] {
            assert_eq!(at(micros, ID).encode("gizmo_cd"), None, "{micros}");
        }
        let rows = vec![(1, at(-1, ID)), (2, at(-2, ID))];
        assert_eq!(
            to_list_page(rows, 1, "gizmo_cd"),
            Err(ListPageOutOfRange { micros: -1 })
        );
    }

    #[test]
    fn a_tag_off_the_tag_grammar_is_refused() {
        for tag in ["cd", "gizmo.cd", "Gizmo_cd", "gizmo_cdx", "_cd", "gizmo_c1"] {
            assert!(!is_cursor_tag(tag), "{tag}");
        }
        for tag in ["gizmo_cd", "cell_ua", "session_cd"] {
            assert!(is_cursor_tag(tag), "{tag}");
        }
    }

    /// `list_page_cursor_vectors.json`, a byte-identical copy of `fuz_app`'s
    /// `src/test/db/list_page_cursor_vectors.json`, which its twin tests read:
    /// each valid row round-trips under its list's grammar, each malformed row
    /// reads as `None` there.
    #[test]
    fn the_shared_cursor_vectors() {
        const TABLE: &str = include_str!("list_page_cursor_vectors.json");
        let table: serde_json::Value = serde_json::from_str(TABLE).expect("vectors parse");
        let grammar = |list: &str| -> ListPageCursorGrammar {
            let g = &table["grammars"][list];
            let tags: Vec<&'static str> = g["tags"]
                .as_array()
                .expect("tags")
                .iter()
                .map(|t| &*Box::leak(t.as_str().expect("tag").to_owned().into_boxed_str()))
                .collect();
            let id_kind = match g["id_kind"].as_str() {
                Some("uuid") => ListPageIdKind::Uuid,
                Some("hash") => ListPageIdKind::Hash,
                other => panic!("unknown id kind {other:?}"),
            };
            ListPageCursorGrammar::new(Box::leak(tags.into_boxed_slice()), id_kind)
        };
        let valid = table["valid"].as_array().expect("valid rows");
        let malformed = table["malformed"].as_array().expect("malformed rows");
        assert!(!valid.is_empty() && !malformed.is_empty());
        for row in valid {
            let cursor = row["cursor"].as_str().expect("cursor");
            let tag = row["tag"].as_str().expect("tag");
            let position = ListPagePosition {
                micros: row["micros"]
                    .as_str()
                    .expect("micros")
                    .parse()
                    .expect("micros"),
                id: row["id"].as_str().expect("id").to_owned(),
            };
            assert_eq!(position.encode(tag).as_deref(), Some(cursor));
            let parsed = grammar(row["list"].as_str().expect("list")).parse(cursor);
            assert_eq!(parsed, Some((tag, position)), "{cursor:?}");
        }
        for row in malformed {
            let cursor = row["cursor"].as_str().expect("cursor");
            let list = row["list"].as_str().expect("list");
            assert_eq!(
                grammar(list).parse(cursor),
                None,
                "{list} {}: {cursor:?}",
                row["why"]
            );
        }
    }

    #[test]
    fn a_page_takes_limit_rows_and_a_cursor_only_when_a_row_is_past_them() {
        let rows = || [3, 2, 1].map(|n| (n, at(n, ID))).to_vec();
        assert_eq!(
            to_list_page(rows(), 2, "gizmo_ud"),
            Ok(ListPage {
                items: vec![3, 2],
                next_cursor: Some(format!("v1.gizmo_ud.2.{ID}"))
            })
        );
        assert_eq!(
            to_list_page(rows(), 3, "gizmo_ud"),
            Ok(ListPage {
                items: vec![3, 2, 1],
                next_cursor: None
            })
        );
        assert_eq!(
            to_list_page(Vec::<(i64, ListPagePosition)>::new(), 3, "gizmo_ud"),
            Ok(ListPage {
                items: vec![],
                next_cursor: None
            })
        );
    }
}
