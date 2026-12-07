//! The list-paging census over the spine's own action specs
//! (`common::spine_specs`): every list method is named in
//! `fuz_testing::SPINE_LIST_PAGING` with its shape. The planted cases and their
//! lines are `fuz_app`'s `list_paging_census.test.ts` own.

mod common;

use std::sync::Arc;

use fuz_auth::{AuditEmitter, ConnectionCloser, NoopConnectionCloser};
use fuz_realtime::ConnectionRegistry;
use fuz_testing::{
    ListPagingEntry, ListPagingShape, SPINE_LIST_PAGING, assert_list_paging_census,
    check_list_paging_census, check_list_paging_census_inheriting, unreachable_pool,
};

/// Every method the spine ships, built over an unreachable pool — the census
/// reads the names and dispatches nothing.
fn spine_methods() -> Vec<&'static str> {
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let closer: Arc<dyn ConnectionCloser> = Arc::new(NoopConnectionCloser);
    common::spine_specs(audit, closer, Arc::new(ConnectionRegistry::new()))
        .iter()
        .map(|spec| spec.method)
        .collect()
}

const fn entry(shape: ListPagingShape, reason: &'static str) -> ListPagingEntry {
    ListPagingEntry { shape, reason }
}

#[test]
fn the_spine_passes_with_its_table_as_its_own_every_entry_live() {
    // an entry naming no mounted method is stale here, where a consumer
    // inherits it loosely
    assert_eq!(
        check_list_paging_census_inheriting(&spine_methods(), SPINE_LIST_PAGING, &[]),
        Vec::<String>::new()
    );
}

#[test]
fn the_spine_passes_as_a_consumer_runs_it() {
    assert_list_paging_census(&spine_methods(), &[]);
}

#[test]
fn an_undeclared_list_fails_a_non_list_needs_nothing_a_backdoor_is_skipped() {
    assert_eq!(
        check_list_paging_census(&["gizmo_list", "gizmo_get", "_testing_gizmo_list"], &[]),
        [
            "list without a paging entry: gizmo_list — page it with the cursor shape, or name its shape and reason"
        ]
    );
}

#[test]
fn every_shape_but_cursor_needs_a_reason() {
    assert_eq!(
        check_list_paging_census_inheriting(
            &["a_list", "b_list", "c_list"],
            &[
                ("a_list", entry(ListPagingShape::Cursor, "")),
                ("b_list", entry(ListPagingShape::Offset, "  ")),
                ("c_list", entry(ListPagingShape::Bounded, "")),
            ],
            &[],
        ),
        [
            "paging entry without a reason: b_list (offset)",
            "paging entry without a reason: c_list (bounded)",
        ]
    );
}

#[test]
fn a_stale_or_repeated_entry_fails_an_unmounted_inherited_one_does_not() {
    assert_eq!(
        check_list_paging_census(
            &["gizmo_get", "invite_list"],
            &[
                ("gizmo_gone_list", entry(ListPagingShape::Cursor, "")),
                ("gizmo_get", entry(ListPagingShape::Bounded, "one row")),
                ("invite_list", entry(ListPagingShape::Cursor, "")),
            ],
        ),
        [
            "paging entry already inherited: invite_list — the spine's table declares it, pass only your own",
            "stale paging entry: gizmo_get — not a list method",
            "stale paging entry: gizmo_gone_list — no such method is mounted",
        ]
    );
}
