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
//! A list keyed by a natural key carries it in place of the position
//! ([`ListPageNaturalKind`]): a relation list's forward cursor is
//! `v1.<tag>.<key>` (a member's `position`, a field's `name`), and its reverse
//! cursor, over edges that have no id of their own, is
//! `v1.<tag>.<micros>.<id>.<key>`: the edge row's `created_at`, the far end's
//! id, and the edge's key. Neither natural grammar admits a `.`, so every segment
//! is carried raw. Those lists read through [`ListPageCursorGrammar::parse_natural`]
//! and mint through [`ListPageNaturalPosition::encode`].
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

/// The natural key a cursor ends in, for a list keyed by it. The twin's
/// `ListPageNaturalKind`.
///
/// Neither grammar admits the cursor's `.` separator, so the key is carried
/// raw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListPageNaturalKind {
    /// A cell member's fractional-index position: `[0-9A-Za-z]`, 1 to
    /// [`LIST_PAGE_POSITION_LENGTH_MAX`] characters, compared bytewise.
    Position,
    /// A cell field's name: `[a-z][a-z0-9_]*`, at most
    /// [`LIST_PAGE_NAME_LENGTH_MAX`] characters.
    Name,
}

/// The longest position a cursor carries: `fuz_sys`'s
/// `FRACTIONAL_INDEX_LENGTH_MAX`, which `fuz_cell`'s tests hold it to.
pub const LIST_PAGE_POSITION_LENGTH_MAX: usize = 200;

/// The longest field name a cursor carries: `fuz_cell`'s
/// `CELL_FIELD_NAME_LENGTH_MAX`, which its tests hold it to.
pub const LIST_PAGE_NAME_LENGTH_MAX: usize = 64;

impl ListPageNaturalKind {
    /// The longest key of this kind.
    #[must_use]
    pub const fn length_max(self) -> usize {
        match self {
            Self::Position => LIST_PAGE_POSITION_LENGTH_MAX,
            Self::Name => LIST_PAGE_NAME_LENGTH_MAX,
        }
    }

    /// Whether `key` is on this kind's grammar.
    #[must_use]
    pub fn is_valid(self, key: &str) -> bool {
        let bytes = key.as_bytes();
        if bytes.is_empty() || bytes.len() > self.length_max() {
            return false;
        }
        match self {
            Self::Position => bytes.iter().all(u8::is_ascii_alphanumeric),
            Self::Name => {
                bytes[0].is_ascii_lowercase()
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
            }
        }
    }
}

/// A list's cursor grammar: the tags it mints and what follows the tag.
///
/// One tag per order it serves; a cursor is well-formed on the list only when
/// it names one of these tags. The twin's `ListPageCursorGrammar`.
///
/// - `id_kind` alone ([`Self::new`]): `<micros>.<id>`, a row's sort key and
///   id (`cell_list`).
/// - `natural_kind` alone ([`Self::natural`]): `<key>`, a list in its natural key's
///   order (a forward relation list).
/// - both ([`Self::edge`]): `<micros>.<id>.<key>`, an edge with no id of its
///   own, in the order of its `created_at`, its far end's id, then its key (a
///   reverse relation list).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPageCursorGrammar {
    pub tags: &'static [&'static str],
    pub id_kind: Option<ListPageIdKind>,
    pub natural_kind: Option<ListPageNaturalKind>,
}

impl ListPageCursorGrammar {
    /// A grammar over `tags` and a row's `<micros>.<id>`, each tag on the tag
    /// grammar: the list's name, `_`, and the order's two letters
    /// (`[a-z]+_[a-z]{2}`, the twin's `LIST_PAGE_CURSOR_TAG_REGEX`).
    ///
    /// # Panics
    ///
    /// When `tags` is empty or a tag is off the tag grammar — at compile time
    /// for a grammar declared as a `const`.
    #[must_use]
    pub const fn new(tags: &'static [&'static str], id_kind: ListPageIdKind) -> Self {
        Self::checked(tags, Some(id_kind), None)
    }

    /// A grammar over `tags` and a natural key alone, `<key>`.
    ///
    /// # Panics
    ///
    /// As [`Self::new`].
    #[must_use]
    pub const fn natural(tags: &'static [&'static str], natural_kind: ListPageNaturalKind) -> Self {
        Self::checked(tags, None, Some(natural_kind))
    }

    /// A grammar over `tags` and an edge's `<micros>.<id>.<key>`.
    ///
    /// # Panics
    ///
    /// As [`Self::new`].
    #[must_use]
    pub const fn edge(
        tags: &'static [&'static str],
        id_kind: ListPageIdKind,
        natural_kind: ListPageNaturalKind,
    ) -> Self {
        Self::checked(tags, Some(id_kind), Some(natural_kind))
    }

    const fn checked(
        tags: &'static [&'static str],
        id_kind: Option<ListPageIdKind>,
        natural_kind: Option<ListPageNaturalKind>,
    ) -> Self {
        assert!(!tags.is_empty(), "a list page cursor grammar names no tag");
        let mut i = 0;
        while i < tags.len() {
            assert!(
                is_cursor_tag(tags[i]),
                "a list page cursor tag is off the tag grammar"
            );
            i += 1;
        }
        Self {
            tags,
            id_kind,
            natural_kind,
        }
    }

    /// The longest cursor of this list: `v1.`, its longest tag, then `.` and
    /// each segment at its longest — 18 digits and the id for an id kind (96
    /// for a session's digest under `session_cd`), the key for a natural kind.
    /// The twin's `list_page_cursor_length_max`.
    #[must_use]
    pub fn length_max(&self) -> usize {
        let tag = self.tags.iter().map(|t| t.len()).max().unwrap_or(0);
        LIST_PAGE_CURSOR_VERSION.len()
            + 1
            + tag
            + self
                .id_kind
                .map_or(0, |k| 1 + MICROS_DIGITS_MAX + 1 + k.id_length())
            + self.natural_kind.map_or(0, |k| 1 + k.length_max())
    }

    /// Read a cursor of this list: the tag it names, one of the grammar's, and
    /// its position — or `None` when it names no tag of the list, its micros
    /// are off the grammar or past [`LIST_PAGE_MICROS_MAX`], or its id isn't
    /// the kind's canonical form. A grammar with a natural kind reads through
    /// [`Self::parse_natural`], and here reads nothing. The twin's
    /// `parse_list_page_cursor`.
    #[must_use]
    pub fn parse(&self, cursor: &str) -> Option<(&'static str, ListPagePosition)> {
        if self.natural_kind.is_some() {
            return None;
        }
        let id_kind = self.id_kind?;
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
        if version != LIST_PAGE_CURSOR_VERSION {
            return None;
        }
        let tag = self.tags.iter().copied().find(|t| *t == tag)?;
        Some((tag, parse_position(micros, id, id_kind)?))
    }

    /// Read a natural cursor of this list: the tag it names and its position, or
    /// `None` when it isn't one of the grammar's, or the grammar has no key
    /// kind. The twin's `parse_list_page_natural_cursor`.
    #[must_use]
    pub fn parse_natural(&self, cursor: &str) -> Option<(&'static str, ListPageNaturalPosition)> {
        let natural_kind = self.natural_kind?;
        if cursor.len() > self.length_max() {
            return None;
        }
        let parts: Vec<&str> = cursor.split('.').collect();
        let (version, tag, edge, key) = match (self.id_kind, parts.as_slice()) {
            (None, [version, tag, key]) => (*version, *tag, None, *key),
            (Some(id_kind), [version, tag, micros, id, key]) => (
                *version,
                *tag,
                Some(parse_position(micros, id, id_kind)?),
                *key,
            ),
            _ => return None,
        };
        if version != LIST_PAGE_CURSOR_VERSION || !natural_kind.is_valid(key) {
            return None;
        }
        let tag = self.tags.iter().copied().find(|t| *t == tag)?;
        Some((
            tag,
            ListPageNaturalPosition {
                edge,
                key: key.to_owned(),
            },
        ))
    }
}

/// A cursor's `<micros>.<id>`, or `None` off the grammar or past
/// [`LIST_PAGE_MICROS_MAX`].
fn parse_position(micros: &str, id: &str, id_kind: ListPageIdKind) -> Option<ListPagePosition> {
    if !is_canonical_micros(micros) || !id_kind.is_canonical(id) {
        return None;
    }
    let micros: i64 = micros.parse().ok()?;
    if micros > LIST_PAGE_MICROS_MAX {
        return None;
    }
    Some(ListPagePosition {
        micros,
        id: id.to_owned(),
    })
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

/// A position in a list keyed by a natural key ([`ListPageNaturalKind`]): the key,
/// and for an edge list the edge's `created_at` in micros and its far end's
/// id ahead of it. The twin's `ListPageNaturalPosition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPageNaturalPosition {
    /// The edge's micros and far end's id, `None` for a list keyed by the key
    /// alone.
    pub edge: Option<ListPagePosition>,
    pub key: String,
}

impl ListPageNaturalPosition {
    /// Mint the cursor for this position under `tag`, or `None` when the key
    /// is off `natural_kind`'s grammar or the edge's micros are outside zero
    /// through [`LIST_PAGE_MICROS_MAX`] (a row written by hand, past the
    /// wire's checks). The twin's `encode_list_page_natural_cursor`.
    #[must_use]
    pub fn encode(&self, tag: &str, natural_kind: ListPageNaturalKind) -> Option<String> {
        if !natural_kind.is_valid(&self.key) {
            return None;
        }
        Some(match &self.edge {
            None => format!("{LIST_PAGE_CURSOR_VERSION}.{tag}.{}", self.key),
            Some(edge) => format!("{}.{}", edge.encode(tag)?, self.key),
        })
    }
}

/// A list row whose natural position no cursor can carry.
///
/// Its key is off the natural kind's grammar, or its edge's micros outside the
/// cursor range — reachable only by data written by hand, so the page fails
/// loudly.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("a list row's position is outside the cursor grammar: {position:?}")]
pub struct ListPageNaturalUnencodable {
    pub position: ListPageNaturalPosition,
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

/// Build a page of a list keyed by a natural key from the rows a query read.
///
/// The rows come with `LIMIT limit + 1`, each with its natural position:
/// [`to_list_page`]'s rule, its next cursor naming `tag`. The twin's
/// `to_list_page_natural` over `encode_list_page_natural_cursor`.
///
/// # Errors
///
/// [`ListPageNaturalUnencodable`] when the next cursor's row mints no cursor
/// ([`ListPageNaturalPosition::encode`]).
pub fn to_list_page_natural<T>(
    rows: Vec<(T, ListPageNaturalPosition)>,
    limit: usize,
    tag: &str,
    natural_kind: ListPageNaturalKind,
) -> Result<ListPage<T>, ListPageNaturalUnencodable> {
    let more = rows.len() > limit;
    let mut items = Vec::with_capacity(rows.len().min(limit));
    let mut last = None;
    for (item, position) in rows.into_iter().take(limit) {
        items.push(item);
        last = Some(position);
    }
    let next_cursor = match last.filter(|_| more) {
        None => None,
        Some(position) => Some(
            position
                .encode(tag, natural_kind)
                .ok_or(ListPageNaturalUnencodable { position })?,
        ),
    };
    Ok(ListPage { items, next_cursor })
}

/// A natural key's SQL compared bytewise, `COLLATE "C"`.
///
/// As a fractional-index position and the twins' engines need: a database's
/// own collation (`en_US.UTF-8`) sorts `a` before `B`, which misorders a
/// position and would order the two spines' engines differently.
/// `cell_member.position` carries `COLLATE "C"` on its column, so a read of it
/// alone needs none of this and keeps its index; a name and an edge list's
/// composite order still do. The twin's `list_page_natural_collate_sql`.
#[must_use]
pub fn list_page_natural_collate_sql(key: &str) -> String {
    format!("{key} COLLATE \"C\"")
}

/// The SQL a natural cursor's after-predicate compares: the edge's `created_at`
/// and far-end id (for an edge list) and its key.
#[derive(Debug, Clone, Copy)]
pub struct ListPageNaturalColumns<'a> {
    pub edge: Option<(&'a str, &'a str)>,
    pub key: &'a str,
}

/// The 1-based placeholders a natural cursor's after-predicate binds: the edge's
/// micros (an `i64`) and id (text, cast to `uuid`) for an edge list, and the
/// key (text).
#[derive(Debug, Clone, Copy)]
pub struct ListPageNaturalParams {
    pub edge: Option<(usize, usize)>,
    pub key: usize,
}

/// The predicate admitting the rows after a natural cursor's position.
///
/// For a list keyed by its key alone, `key > $key` bytewise; for an edge
/// list, the rows after `(created_at, far id, key)` in
/// [`list_page_natural_order_sql`]'s order. The twin's
/// `list_page_natural_after_sql`.
///
/// # Panics
///
/// When `columns` names an edge and `params` binds none — a caller's bug.
#[must_use]
pub fn list_page_natural_after_sql(
    columns: ListPageNaturalColumns<'_>,
    params: ListPageNaturalParams,
    direction: ListPageDirection,
) -> String {
    let op = direction.after_op();
    let key_after = format!(
        "{} {op} ${}",
        list_page_natural_collate_sql(columns.key),
        params.key
    );
    let Some((created_at, id)) = columns.edge else {
        return format!("({key_after})");
    };
    #[expect(
        clippy::expect_used,
        reason = "an edge list's columns and params are declared together"
    )]
    let (micros_param, id_param) = params
        .edge
        .expect("an edge list position binds its micros and id");
    let at = format!(
        "('1970-01-01T00:00:00Z'::timestamptz + ${micros_param}::bigint * interval '1 microsecond')"
    );
    let id_at = format!("${id_param}::text::uuid");
    format!(
        "({created_at} {op} {at} OR ({created_at} = {at} AND ({id} {op} {id_at} OR ({id} = {id_at} AND {key_after}))))"
    )
}

/// An edge list's page order: the edge's `created_at`, its far end's id, then
/// its key bytewise, all in one direction. The twin's
/// `list_page_natural_order_sql`.
#[must_use]
pub fn list_page_natural_order_sql(
    created_at: &str,
    id: &str,
    key: &str,
    direction: ListPageDirection,
) -> String {
    let dir = direction.sql();
    format!(
        "{created_at} {dir}, {id} {dir}, {} {dir}",
        list_page_natural_collate_sql(key)
    )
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
    /// reads as `None` there, by both parses.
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
            let tags = Box::leak(tags.into_boxed_slice());
            let id_kind = match g["id_kind"].as_str() {
                Some("uuid") => Some(ListPageIdKind::Uuid),
                Some("hash") => Some(ListPageIdKind::Hash),
                None if g["id_kind"].is_null() => None,
                other => panic!("unknown id kind {other:?}"),
            };
            let natural_kind = match g.get("natural_kind").and_then(|k| k.as_str()) {
                None => None,
                Some("position") => Some(ListPageNaturalKind::Position),
                Some("name") => Some(ListPageNaturalKind::Name),
                Some(other) => panic!("unknown natural kind {other:?}"),
            };
            match (id_kind, natural_kind) {
                (Some(id), None) => ListPageCursorGrammar::new(tags, id),
                (None, Some(key)) => ListPageCursorGrammar::natural(tags, key),
                (Some(id), Some(key)) => ListPageCursorGrammar::edge(tags, id, key),
                (None, None) => panic!("{list} names no tail"),
            }
        };
        let valid = table["valid"].as_array().expect("valid rows");
        let malformed = table["malformed"].as_array().expect("malformed rows");
        assert!(!valid.is_empty() && !malformed.is_empty());
        for row in valid {
            let cursor = row["cursor"].as_str().expect("cursor");
            let tag = row["tag"].as_str().expect("tag");
            let grammar = grammar(row["list"].as_str().expect("list"));
            let position = row.get("micros").map(|micros| ListPagePosition {
                micros: micros.as_str().expect("micros").parse().expect("micros"),
                id: row["id"].as_str().expect("id").to_owned(),
            });
            match (grammar.natural_kind, row.get("key")) {
                (Some(natural_kind), Some(key)) => {
                    let position = ListPageNaturalPosition {
                        edge: position,
                        key: key.as_str().expect("key").to_owned(),
                    };
                    assert_eq!(position.encode(tag, natural_kind).as_deref(), Some(cursor));
                    assert_eq!(
                        grammar.parse_natural(cursor),
                        Some((tag, position)),
                        "{cursor:?}"
                    );
                    assert_eq!(grammar.parse(cursor), None, "{cursor:?}");
                }
                (None, None) => {
                    let position = position.expect("a keyed row's micros and id");
                    assert_eq!(position.encode(tag).as_deref(), Some(cursor));
                    assert_eq!(grammar.parse(cursor), Some((tag, position)), "{cursor:?}");
                    assert_eq!(grammar.parse_natural(cursor), None, "{cursor:?}");
                }
                _ => panic!("a row's key and its list's natural kind disagree: {cursor:?}"),
            }
            assert!(cursor.len() <= grammar.length_max(), "{cursor:?}");
        }
        for row in malformed {
            let cursor = row["cursor"].as_str().expect("cursor");
            let list = row["list"].as_str().expect("list");
            let grammar = grammar(list);
            let label = format!("{list} {}: {cursor:?}", row["why"]);
            assert_eq!(grammar.parse(cursor), None, "{label}");
            assert_eq!(grammar.parse_natural(cursor), None, "{label}");
        }
    }

    #[test]
    fn the_longest_natural_cursor_of_a_list_is_its_cap() {
        const MEMBER_FORWARD: ListPageCursorGrammar =
            ListPageCursorGrammar::natural(&["member_pa"], ListPageNaturalKind::Position);
        const MEMBER_REVERSE: ListPageCursorGrammar = ListPageCursorGrammar::edge(
            &["member_ca"],
            ListPageIdKind::Uuid,
            ListPageNaturalKind::Position,
        );
        const FIELD_REVERSE: ListPageCursorGrammar = ListPageCursorGrammar::edge(
            &["field_ca"],
            ListPageIdKind::Uuid,
            ListPageNaturalKind::Name,
        );
        let position = "z".repeat(LIST_PAGE_POSITION_LENGTH_MAX);
        let natural = ListPageNaturalPosition {
            edge: None,
            key: position.clone(),
        };
        let edge = ListPageNaturalPosition {
            edge: Some(at(LIST_PAGE_MICROS_MAX, ID)),
            key: position,
        };
        assert_eq!(MEMBER_FORWARD.length_max(), 213);
        assert_eq!(
            natural
                .encode("member_pa", ListPageNaturalKind::Position)
                .map(|c| c.len()),
            Some(213)
        );
        assert_eq!(MEMBER_REVERSE.length_max(), 269);
        assert_eq!(
            edge.encode("member_ca", ListPageNaturalKind::Position)
                .map(|c| c.len()),
            Some(269)
        );
        assert_eq!(FIELD_REVERSE.length_max(), 132);
        assert_eq!(GIZMO.parse_natural(&format!("v1.gizmo_cd.1.{ID}")), None);
        assert_eq!(
            MEMBER_REVERSE.parse(&format!("v1.member_ca.1.{ID}.a0")),
            None
        );
    }

    #[test]
    fn a_natural_position_off_its_grammar_mints_no_cursor() {
        for key in [
            "",
            "a.b",
            "a-b",
            &"z".repeat(LIST_PAGE_POSITION_LENGTH_MAX + 1),
        ] {
            let p = ListPageNaturalPosition {
                edge: None,
                key: key.to_owned(),
            };
            assert_eq!(
                p.encode("member_pa", ListPageNaturalKind::Position),
                None,
                "{key}"
            );
        }
        let past = ListPageNaturalPosition {
            edge: Some(at(-1, ID)),
            key: "a0".to_owned(),
        };
        assert_eq!(
            past.encode("member_ca", ListPageNaturalKind::Position),
            None
        );
        assert_eq!(
            to_list_page_natural(
                vec![(1, past.clone()), (2, past.clone())],
                1,
                "member_ca",
                ListPageNaturalKind::Position
            ),
            Err(ListPageNaturalUnencodable { position: past })
        );
        let key = |k: &str| ListPageNaturalPosition {
            edge: None,
            key: k.to_owned(),
        };
        assert_eq!(
            to_list_page_natural(
                vec![(1, key("a0")), (2, key("a1"))],
                1,
                "member_pa",
                ListPageNaturalKind::Position
            ),
            Ok(ListPage {
                items: vec![1],
                next_cursor: Some("v1.member_pa.a0".to_owned())
            })
        );
    }

    #[test]
    fn a_name_key_is_the_field_name_grammar() {
        for name in [
            "a",
            "tags",
            "cover_image_2",
            &"a".repeat(LIST_PAGE_NAME_LENGTH_MAX),
        ] {
            assert!(ListPageNaturalKind::Name.is_valid(name), "{name}");
        }
        for name in ["", "2tags", "_tags", "Tags", "a-b", "a.b", &"a".repeat(65)] {
            assert!(!ListPageNaturalKind::Name.is_valid(name), "{name}");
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
