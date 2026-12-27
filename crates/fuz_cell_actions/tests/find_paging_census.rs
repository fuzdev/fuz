//! The find-paging census over the spine's own action specs
//! (`common::spine_specs`): every find method, and each list of another name,
//! is in `fuz_testing::SPINE_FIND_PAGING` with its shape. The planted cases and their
//! lines are `fuz_app`'s `find_paging_census.test.ts` own.

use crate::common;

use fuz_testing::{
    FindPagingEntry, FindPagingShape, SPINE_FIND_PAGING, assert_find_paging_census,
    check_find_paging_census, check_find_paging_census_inheriting,
};

/// Every method the spine ships, built over an unreachable pool — the census
/// reads the names and dispatches nothing.
fn spine_methods() -> Vec<&'static str> {
    common::detached_spine_specs()
        .iter()
        .map(|spec| spec.method)
        .collect()
}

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

#[test]
fn the_spine_table_names_each_cursor_find_s_grammar_tags() {
    let tags = |method: &str| {
        SPINE_FIND_PAGING
            .iter()
            .find(|(m, _)| *m == method)
            .map(|(_, e)| e.tags)
    };
    assert_eq!(
        tags("cell_find"),
        Some(fuz_cell::cell_schema::CELL_FIND_CURSOR_GRAMMAR.tags)
    );
    assert_eq!(
        tags("invite_find"),
        Some(fuz_auth::INVITE_FIND_CURSOR_GRAMMAR.tags)
    );
    assert_eq!(
        tags("admin_session_find"),
        Some(fuz_auth::ADMIN_SESSION_FIND_CURSOR_GRAMMAR.tags)
    );
    assert_eq!(
        tags("cell_grant_find"),
        Some(fuz_cell::cell_grant_schema::CELL_GRANT_FIND_CURSOR_GRAMMAR.tags)
    );
    // a relation find's two directions, forward then reverse
    let both = |a: &[&'static str], b: &[&'static str]| [a, b].concat();
    assert_eq!(
        tags("cell_item_find").map(<[_]>::to_vec),
        Some(both(
            fuz_cell::cell_item_schema::CELL_ITEM_FIND_FORWARD_CURSOR_GRAMMAR.tags,
            fuz_cell::cell_item_schema::CELL_ITEM_FIND_REVERSE_CURSOR_GRAMMAR.tags,
        ))
    );
    assert_eq!(
        tags("cell_field_find").map(<[_]>::to_vec),
        Some(both(
            fuz_cell::cell_field_schema::CELL_FIELD_FIND_FORWARD_CURSOR_GRAMMAR.tags,
            fuz_cell::cell_field_schema::CELL_FIELD_FIND_REVERSE_CURSOR_GRAMMAR.tags,
        ))
    );
}

#[test]
fn the_spine_passes_with_its_table_as_its_own_every_entry_live() {
    // an entry naming no mounted method is stale here, where a consumer
    // inherits it loosely
    assert_eq!(
        check_find_paging_census_inheriting(&spine_methods(), SPINE_FIND_PAGING, &[]),
        Vec::<String>::new()
    );
}

#[test]
fn the_spine_passes_as_a_consumer_runs_it() {
    assert_find_paging_census(&spine_methods(), &[]);
}

#[test]
fn the_spine_lists_that_a_name_does_not_mark_as_finds_are_declared() {
    let declared: Vec<_> = SPINE_FIND_PAGING
        .iter()
        .filter(|(method, _)| !method.ends_with("_find"))
        .map(|(method, entry)| (*method, entry.shape))
        .collect();
    assert_eq!(
        declared,
        [
            ("actor_search", FindPagingShape::Capped),
            ("audit_log_role_grant_history", FindPagingShape::Offset),
            ("role_grant_offer_history", FindPagingShape::Offset),
        ]
    );
}

#[test]
fn an_undeclared_find_fails_a_non_find_needs_nothing_a_backdoor_is_skipped() {
    assert_eq!(
        check_find_paging_census(&["gizmo_find", "gizmo_get", "_testing_gizmo_find"], &[]),
        [
            "find without a paging entry: gizmo_find — page it with the cursor shape, or name its shape and reason"
        ]
    );
}

#[test]
fn every_shape_but_cursor_needs_a_reason() {
    assert_eq!(
        check_find_paging_census_inheriting(
            &["a_find", "b_find", "c_find"],
            &[
                ("a_find", cursor(&["a_cd"])),
                ("b_find", entry(FindPagingShape::Offset, "  ")),
                ("c_find", entry(FindPagingShape::Bounded, "")),
            ],
            &[],
        ),
        [
            "paging entry without a reason: b_find (offset)",
            "paging entry without a reason: c_find (bounded)",
        ]
    );
}

#[test]
fn an_own_entry_may_name_a_list_whose_name_is_not_a_find() {
    assert_eq!(
        check_find_paging_census(
            &["gizmo_history"],
            &[(
                "gizmo_history",
                entry(FindPagingShape::Offset, "limit and offset"),
            )],
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_stale_or_repeated_entry_fails_an_unmounted_inherited_one_does_not() {
    assert_eq!(
        check_find_paging_census(
            &["invite_find"],
            &[
                ("gizmo_gone_find", cursor(&["gizmo_cd"])),
                (
                    "gizmo_history",
                    entry(FindPagingShape::Offset, "limit and offset"),
                ),
                ("invite_find", cursor(&["invite_cd"])),
            ],
        ),
        [
            "paging entry already inherited: invite_find — the spine's table declares it, pass only your own",
            "stale paging entry: gizmo_gone_find — no such method is mounted",
            "stale paging entry: gizmo_history — no such method is mounted",
        ]
    );
}

#[test]
fn a_cursor_entry_names_its_tags_and_only_a_cursor_entry_does() {
    assert_eq!(
        check_find_paging_census_inheriting(
            &["a_find", "b_find"],
            &[
                ("a_find", entry(FindPagingShape::Cursor, "")),
                (
                    "b_find",
                    FindPagingEntry {
                        shape: FindPagingShape::Bounded,
                        reason: "one row",
                        tags: &["b_cd"],
                    },
                ),
            ],
            &[],
        ),
        [
            "cursor paging entry without tags: a_find",
            "paging entry with tags but not the cursor shape: b_find (bounded)",
        ]
    );
}

#[test]
fn no_two_finds_share_a_tag_inherited_and_own_together() {
    assert_eq!(
        check_find_paging_census(
            &["gizmo_find", "widget_find"],
            &[
                ("gizmo_find", cursor(&["gizmo_cd", "invite_cd"])),
                ("widget_find", cursor(&["gizmo_cd"])),
            ],
        ),
        [
            "cursor tag shared: gizmo_cd — gizmo_find, widget_find (a find's cursor must be refused by every other)",
            "cursor tag shared: invite_cd — gizmo_find, invite_find (a find's cursor must be refused by every other)",
        ]
    );
}
