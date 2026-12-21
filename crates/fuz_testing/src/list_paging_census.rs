//! The list-paging census: every list method a backend mounts declares how it
//! pages, so an unbounded list can't land silently.
//!
//! The overview is the crate doc § The list-paging census. A `cursor` entry
//! names the tags its cursors carry, and no two lists, the inherited and the
//! own together, share a tag, so no list's cursor is well-formed on another. Twin of `fuz_app`'s
//! `testing/cross_backend/list_paging_census.ts`, with an identical spine
//! table; the lines both twins emit are byte-identical, in the same order.

use crate::rate_limit_census::has_reason;

/// How a list method pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListPagingShape {
    /// The keyset page shape (`fuz_db::list_page`): `{limit?, cursor?}` to
    /// `{items, next_cursor}`, newest first. The one shape a growing list
    /// converts to.
    Cursor,
    /// `limit` / `offset`, to convert: a row inserted or deleted between
    /// fetches shifts the next page, and an offset costs its depth.
    Offset,
    /// A keyset on the list's own monotonic key (an audit `seq`, an item
    /// `position`).
    NaturalKey,
    /// The newest N rows, the older ones unreachable; to convert.
    Capped,
    /// Every row at once, uncapped; to convert.
    Unbounded,
    /// Bounded by construction (a per-account cap enforced at every write), so
    /// it needs no page.
    Bounded,
}

impl ListPagingShape {
    /// The shape's name in the census lines, the TS twin's `ListPagingShape`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cursor => "cursor",
            Self::Offset => "offset",
            Self::NaturalKey => "natural_key",
            Self::Capped => "capped",
            Self::Unbounded => "unbounded",
            Self::Bounded => "bounded",
        }
    }
}

/// A list method's paging entry.
///
/// Its shape, and why, for every shape but [`ListPagingShape::Cursor`] (empty
/// there), and for that shape the tags its cursors carry
/// (`fuz_db::list_page::ListPageCursorGrammar::tags`; empty for every other).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPagingEntry {
    pub shape: ListPagingShape,
    pub reason: &'static str,
    pub tags: &'static [&'static str],
}

/// The name suffix that makes a method a list method.
pub const LIST_PAGING_CENSUS_SUFFIX: &str = "_list";

/// The method-name prefix of the testing backdoors, which the census skips.
pub const LIST_PAGING_CENSUS_SKIPPED_PREFIX: &str = "_testing_";

const fn entry(shape: ListPagingShape, reason: &'static str) -> ListPagingEntry {
    ListPagingEntry {
        shape,
        reason,
        tags: &[],
    }
}

const fn cursor(tags: &'static [&'static str]) -> ListPagingEntry {
    ListPagingEntry {
        shape: ListPagingShape::Cursor,
        reason: "",
        tags,
    }
}

/// The spine's own list methods and how each pages. Twin of `fuz_app`'s
/// `SPINE_LIST_PAGING`, entry for entry.
pub const SPINE_LIST_PAGING: &[(&str, ListPagingEntry)] = &[
    (
        "account_session_list",
        entry(
            ListPagingShape::Bounded,
            "an account's live sessions, capped at DEFAULT_MAX_SESSIONS at every session creation",
        ),
    ),
    (
        "account_token_list",
        entry(
            ListPagingShape::Bounded,
            "an account's API tokens, capped at DEFAULT_MAX_TOKENS at every mint",
        ),
    ),
    (
        "admin_account_list",
        entry(
            ListPagingShape::Offset,
            "limit and offset over every account",
        ),
    ),
    ("admin_session_list", cursor(&["session_cd"])),
    (
        "audit_log_list",
        entry(
            ListPagingShape::Offset,
            "limit and offset, with since_seq gap-fill for the audit stream",
        ),
    ),
    (
        "cell_audit_list",
        entry(
            ListPagingShape::NaturalKey,
            "a keyset on the event seq (seq_before)",
        ),
    ),
    (
        "cell_field_list",
        entry(
            ListPagingShape::NaturalKey,
            "a keyset on the field name (name_after)",
        ),
    ),
    (
        "cell_grant_list",
        entry(ListPagingShape::Unbounded, "every grant on one cell"),
    ),
    (
        "cell_item_list",
        entry(
            ListPagingShape::NaturalKey,
            "a keyset on the item position (position_after)",
        ),
    ),
    (
        "cell_list",
        cursor(&["cell_cd", "cell_ca", "cell_ud", "cell_ua"]),
    ),
    ("invite_list", cursor(&["invite_cd"])),
    (
        "role_grant_offer_list",
        entry(
            ListPagingShape::Unbounded,
            "an account's pending offers, each expiring, none capped",
        ),
    ),
];

/// Whether `method` is a list method the census covers.
#[must_use]
pub fn list_paging_census_covers(method: &str) -> bool {
    method.ends_with(LIST_PAGING_CENSUS_SUFFIX)
        && !method.starts_with(LIST_PAGING_CENSUS_SKIPPED_PREFIX)
}

fn find<'a>(table: &'a [(&str, ListPagingEntry)], method: &str) -> Option<&'a ListPagingEntry> {
    table.iter().find(|(m, _)| *m == method).map(|(_, e)| e)
}

fn sorted<'a>(table: &'a [(&'a str, ListPagingEntry)]) -> Vec<(&'a str, &'a ListPagingEntry)> {
    let mut rows: Vec<_> = table.iter().map(|(m, e)| (*m, e)).collect();
    rows.sort_by_key(|(m, _)| *m);
    rows
}

/// The census's pure half: one line per problem, every problem listed, empty
/// when the census holds. `table` is the backend's own entries;
/// [`SPINE_LIST_PAGING`] is inherited.
///
/// The lines: the table's own (a shape other than `cursor` without a reason, a
/// `cursor` entry without tags or another shape with them, an own entry
/// repeating an inherited one), then each tag two lists share, then each
/// mounted list method with no entry, then each stale own entry (no such method mounted, or not a list
/// method); within each group, in method order. The TS twin's word for word.
#[must_use]
pub fn check_list_paging_census(
    methods: &[&str],
    table: &[(&str, ListPagingEntry)],
) -> Vec<String> {
    check_list_paging_census_inheriting(methods, table, SPINE_LIST_PAGING)
}

/// [`check_list_paging_census`] over an explicit inherited table, so its rules
/// test against any.
#[must_use]
pub fn check_list_paging_census_inheriting(
    methods: &[&str],
    table: &[(&str, ListPagingEntry)],
    inherited: &[(&str, ListPagingEntry)],
) -> Vec<String> {
    let mut problems = Vec::new();
    let entry_problems =
        |problems: &mut Vec<String>, method: &str, entry: &ListPagingEntry, prefix: &str| {
            let shape = entry.shape.as_str();
            if entry.shape != ListPagingShape::Cursor && !has_reason(entry.reason) {
                problems.push(format!(
                    "{prefix}paging entry without a reason: {method} ({shape})"
                ));
            }
            let tagged = !entry.tags.is_empty();
            if entry.shape == ListPagingShape::Cursor && !tagged {
                problems.push(format!(
                    "{prefix}cursor paging entry without tags: {method}"
                ));
            } else if entry.shape != ListPagingShape::Cursor && tagged {
                problems.push(format!(
                    "{prefix}paging entry with tags but not the cursor shape: {method} ({shape})"
                ));
            }
        };
    for (method, entry) in sorted(inherited) {
        entry_problems(&mut problems, method, entry, "inherited ");
    }
    for (method, entry) in sorted(table) {
        entry_problems(&mut problems, method, entry, "");
        if find(inherited, method).is_some() {
            problems.push(format!(
                "paging entry already inherited: {method} — the spine's table declares it, pass only your own"
            ));
        }
    }
    let mut owners: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for (method, entry) in inherited.iter().chain(table) {
        for tag in entry.tags {
            owners.entry(tag).or_default().insert(method);
        }
    }
    for (tag, methods) in owners {
        if methods.len() > 1 {
            let methods: Vec<&str> = methods.into_iter().collect();
            problems.push(format!(
                "cursor tag shared: {tag} — {} (a list's cursor must be refused by every other)",
                methods.join(", ")
            ));
        }
    }
    let mut lists: Vec<&str> = methods
        .iter()
        .copied()
        .filter(|m| list_paging_census_covers(m))
        .collect();
    lists.sort_unstable();
    lists.dedup();
    for method in lists {
        if find(table, method).is_none() && find(inherited, method).is_none() {
            problems.push(format!(
                "list without a paging entry: {method} — page it with the cursor shape, or name its shape and reason"
            ));
        }
    }
    for (method, _) in sorted(table) {
        if !methods.contains(&method) {
            problems.push(format!(
                "stale paging entry: {method} — no such method is mounted"
            ));
        } else if !list_paging_census_covers(method) {
            problems.push(format!("stale paging entry: {method} — not a list method"));
        }
    }
    problems
}

/// Panic listing every problem of the list-paging census.
///
/// # Panics
///
/// When the census finds a problem: an undeclared list, or a stale or
/// reasonless entry.
pub fn assert_list_paging_census(methods: &[&str], table: &[(&str, ListPagingEntry)]) {
    let problems = check_list_paging_census(methods, table);
    assert!(
        problems.is_empty(),
        "list paging census failed:\n  {}",
        problems.join("\n  ")
    );
}
