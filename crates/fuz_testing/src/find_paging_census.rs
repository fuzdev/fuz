//! The find-paging census: every find method a backend mounts declares how it
//! pages, so an unbounded find can't land silently.
//!
//! A method that lists rows under another name, such as a `_history`, is
//! declared in the table by hand: the census can't tell it from a method that
//! answers one thing, so nothing fails until someone adds it.
//!
//! The overview is the crate doc § The find-paging census. A `cursor` entry
//! names the tags its cursors carry, and no two finds, the inherited and the
//! own together, share a tag, so no find's cursor is well-formed on another. Twin of `fuz_app`'s
//! `testing/cross_backend/find_paging_census.ts`, with an identical spine
//! table; the lines both twins emit are byte-identical, in the same order.

use crate::rate_limit_census::has_reason;

/// How a find method pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindPagingShape {
    /// The keyset page shape (`fuz_db::find_page`): `{limit?, cursor?}` to
    /// `{rows, next_cursor}` under a tagged cursor, over a row's sort key and
    /// id or a natural key (an item `position`, a field `name`). The one shape
    /// a growing find converts to.
    Cursor,
    /// `limit` / `offset`, to convert: a row inserted or deleted between
    /// fetches shifts the next page, and an offset costs its depth.
    Offset,
    /// A keyset on the find's own monotonic key carried as a plain input (an
    /// audit `seq`), with no tagged cursor.
    NaturalKey,
    /// The first N rows of the find's order, the rest unreachable; to convert,
    /// unless a narrower query reaches them.
    Capped,
    /// Every row at once, uncapped; to convert.
    Unbounded,
    /// Bounded by construction (a per-account cap enforced at every write), so
    /// it needs no page.
    Bounded,
}

impl FindPagingShape {
    /// The shape's name in the census lines, the TS twin's `FindPagingShape`.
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

/// A paging entry, for a find method or another that lists rows.
///
/// Its shape, and why, for every shape but [`FindPagingShape::Cursor`] (empty
/// there), and for that shape the tags its cursors carry
/// (`fuz_db::find_page::FindPageCursorGrammar::tags`; empty for every other).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindPagingEntry {
    pub shape: FindPagingShape,
    pub reason: &'static str,
    pub tags: &'static [&'static str],
}

/// The name suffix that makes a method a find method.
pub const FIND_PAGING_CENSUS_SUFFIX: &str = "_find";

/// The method-name prefix of the testing backdoors, which the census skips.
pub const FIND_PAGING_CENSUS_SKIPPED_PREFIX: &str = "_testing_";

const fn entry(shape: FindPagingShape, reason: &'static str) -> FindPagingEntry {
    FindPagingEntry {
        shape,
        reason,
        tags: &[],
    }
}

const fn cursor(tags: &'static [&'static str]) -> FindPagingEntry {
    FindPagingEntry {
        shape: FindPagingShape::Cursor,
        reason: "",
        tags,
    }
}

/// The spine's own find methods, and its lists of another name, and how each
/// pages. Twin of `fuz_app`'s `SPINE_FIND_PAGING`, entry for entry.
pub const SPINE_FIND_PAGING: &[(&str, FindPagingEntry)] = &[
    (
        "account_session_find",
        entry(
            FindPagingShape::Bounded,
            "an account's live sessions, capped at DEFAULT_MAX_SESSIONS at every session creation",
        ),
    ),
    (
        "account_token_find",
        entry(
            FindPagingShape::Bounded,
            "an account's API tokens, capped at DEFAULT_MAX_TOKENS at every mint",
        ),
    ),
    (
        "actor_search",
        entry(
            FindPagingShape::Capped,
            "a prefix search: the first matches by name, capped at ACTOR_SEARCH_LIMIT_MAX",
        ),
    ),
    (
        "admin_account_find",
        entry(
            FindPagingShape::Offset,
            "limit and offset over every account",
        ),
    ),
    ("admin_session_find", cursor(&["session_cd"])),
    (
        "audit_log_find",
        entry(
            FindPagingShape::Offset,
            "limit and offset, with since_seq gap-fill for the audit stream",
        ),
    ),
    (
        "audit_log_role_grant_history",
        entry(
            FindPagingShape::Offset,
            "limit and offset over the role_grant_create and role_grant_revoke events",
        ),
    ),
    (
        "cell_audit_find",
        entry(
            FindPagingShape::NaturalKey,
            "a keyset on the event seq (seq_before)",
        ),
    ),
    ("cell_field_find", cursor(&["field_na", "field_ca"])),
    (
        "cell_find",
        cursor(&["cell_cd", "cell_ca", "cell_ud", "cell_ua"]),
    ),
    ("cell_grant_find", cursor(&["grant_ca"])),
    ("cell_item_find", cursor(&["item_pa", "item_ca"])),
    ("invite_find", cursor(&["invite_cd"])),
    (
        "role_grant_offer_find",
        entry(
            FindPagingShape::Unbounded,
            "an account's pending offers, each expiring, none capped",
        ),
    ),
    (
        "role_grant_offer_history",
        entry(
            FindPagingShape::Offset,
            "limit and offset over every offer to or from an account",
        ),
    ),
];

/// Whether `method` is a find method, which the census fails when no entry
/// names it.
#[must_use]
pub fn find_paging_census_covers(method: &str) -> bool {
    method.ends_with(FIND_PAGING_CENSUS_SUFFIX)
        && !method.starts_with(FIND_PAGING_CENSUS_SKIPPED_PREFIX)
}

fn find<'a>(table: &'a [(&str, FindPagingEntry)], method: &str) -> Option<&'a FindPagingEntry> {
    table.iter().find(|(m, _)| *m == method).map(|(_, e)| e)
}

fn sorted<'a>(table: &'a [(&'a str, FindPagingEntry)]) -> Vec<(&'a str, &'a FindPagingEntry)> {
    let mut rows: Vec<_> = table.iter().map(|(m, e)| (*m, e)).collect();
    rows.sort_by_key(|(m, _)| *m);
    rows
}

/// The census's pure half: one line per problem, every problem listed, empty
/// when the census holds. `table` is the backend's own entries;
/// [`SPINE_FIND_PAGING`] is inherited.
///
/// The lines: the table's own (a shape other than `cursor` without a reason, a
/// `cursor` entry without tags or another shape with them, an own entry
/// repeating an inherited one), then each tag two finds share, then each
/// mounted find method with no entry, then each stale own entry (no such method
/// mounted); each group in method order, but the shared tags by tag, and the
/// inherited table's lines ahead of the own. The TS twin's word for word.
#[must_use]
pub fn check_find_paging_census(
    methods: &[&str],
    table: &[(&str, FindPagingEntry)],
) -> Vec<String> {
    check_find_paging_census_inheriting(methods, table, SPINE_FIND_PAGING)
}

/// [`check_find_paging_census`] over an explicit inherited table, so its rules
/// test against any.
#[must_use]
pub fn check_find_paging_census_inheriting(
    methods: &[&str],
    table: &[(&str, FindPagingEntry)],
    inherited: &[(&str, FindPagingEntry)],
) -> Vec<String> {
    let mut problems = Vec::new();
    let entry_problems =
        |problems: &mut Vec<String>, method: &str, entry: &FindPagingEntry, prefix: &str| {
            let shape = entry.shape.as_str();
            if entry.shape != FindPagingShape::Cursor && !has_reason(entry.reason) {
                problems.push(format!(
                    "{prefix}paging entry without a reason: {method} ({shape})"
                ));
            }
            let tagged = !entry.tags.is_empty();
            if entry.shape == FindPagingShape::Cursor && !tagged {
                problems.push(format!(
                    "{prefix}cursor paging entry without tags: {method}"
                ));
            } else if entry.shape != FindPagingShape::Cursor && tagged {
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
                "cursor tag shared: {tag} — {} (a find's cursor must be refused by every other)",
                methods.join(", ")
            ));
        }
    }
    let mut finds: Vec<&str> = methods
        .iter()
        .copied()
        .filter(|m| find_paging_census_covers(m))
        .collect();
    finds.sort_unstable();
    finds.dedup();
    for method in finds {
        if find(table, method).is_none() && find(inherited, method).is_none() {
            problems.push(format!(
                "find without a paging entry: {method} — page it with the cursor shape, or name its shape and reason"
            ));
        }
    }
    for (method, _) in sorted(table) {
        if !methods.contains(&method) {
            problems.push(format!(
                "stale paging entry: {method} — no such method is mounted"
            ));
        }
    }
    problems
}

/// Panic listing every problem of the find-paging census.
///
/// # Panics
///
/// When the census finds a problem: an undeclared find, or a stale or
/// reasonless entry.
pub fn assert_find_paging_census(methods: &[&str], table: &[(&str, FindPagingEntry)]) {
    let problems = check_find_paging_census(methods, table);
    assert!(
        problems.is_empty(),
        "find paging census failed:\n  {}",
        problems.join("\n  ")
    );
}
