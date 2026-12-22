//! PG-backed integration tests for the `fuz_cell` grant / field / member /
//! audit query layers + `query_cell_load_many`.
//!
//! Exercises the raw SQL the unit tests can't reach: the grant UPSERT on
//! the two partial unique indexes, the `(source_id, name)` field UPSERT +
//! soft-delete JOIN filtering, the `(list_id, position)` member collision
//! (`23505`), the move's view filter, fractional-index lex ordering + cursor
//! pagination, the bulk id load, and the metadata-GIN `cell_audit`
//! containment OR.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use crate::common;

use common::fresh_db;
use fuz_cell::cell_access_sql::CellCaller;
use fuz_cell::cell_audit_queries::query_audit_log_list_by_cell;
use fuz_cell::cell_field_queries::{
    query_cell_field_list_for_source, query_cell_field_list_for_target, query_cell_field_remove,
    query_cell_field_set,
};
use fuz_cell::cell_grant_queries::{
    query_cell_grant_create, query_cell_grant_delete, query_cell_grant_get,
    query_cell_grant_list_for_cell, query_cell_grants_for_caller_in_cells,
};
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_member_queries::{
    query_cell_member_insert, query_cell_member_list_for_list, query_cell_member_list_for_member,
    query_cell_member_move, query_cell_member_remove,
};
use fuz_cell::cell_queries::{
    query_cell_create, query_cell_data_bytes, query_cell_delete, query_cell_get,
    query_cell_load_many, query_cell_load_many_within,
};
use fuz_db::{Pool, is_pg_unique_violation};
use fuz_testing::seed_actor;
use serde_json::json;
use uuid::Uuid;

/// Seed a private cell owned by `owner` and return its id.
async fn seed_cell(pool: &Pool, owner: Uuid) -> Uuid {
    let client = pool.get().await.expect("pool.get");
    query_cell_create(
        &client,
        &json!({}),
        Some("note"),
        None,
        None,
        None,
        None,
        Some(owner),
    )
    .await
    .expect("create cell")
    .id
}

// -- cell_grant -------------------------------------------------------------

#[tokio::test]
async fn grant_actor_upserts_and_round_trips() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let viewer = seed_actor(&pool, "viewer").await;
    let cell = seed_cell(&pool, owner).await;

    let principal = CellGrantPrincipalInput::Actor { actor_id: viewer };
    let created = query_cell_grant_create(
        &client,
        cell,
        CellGrantLevel::Viewer,
        &principal,
        Some(owner),
    )
    .await
    .expect("grant create");
    assert_eq!(created.cell_id, cell);
    assert_eq!(created.actor_id, Some(viewer));
    assert_eq!(created.level, CellGrantLevel::Viewer);
    assert!(created.role.is_none());

    // Re-grant the same actor → UPSERT updates level in place (no dup row).
    let releveled = query_cell_grant_create(
        &client,
        cell,
        CellGrantLevel::Editor,
        &principal,
        Some(owner),
    )
    .await
    .expect("grant re-create");
    assert_eq!(releveled.id, created.id, "UPSERT should reuse the row");
    assert_eq!(releveled.level, CellGrantLevel::Editor);

    let fetched = query_cell_grant_get(&client, created.id)
        .await
        .expect("grant get")
        .expect("present");
    assert_eq!(fetched.level, CellGrantLevel::Editor);

    let listed = query_cell_grant_list_for_cell(&client, cell, None, None)
        .await
        .expect("list_for_cell");
    assert_eq!(listed.len(), 1);

    // A delete fenced to a level the grant no longer holds matches nothing.
    assert!(
        query_cell_grant_delete(&client, created.id, Some(CellGrantLevel::Viewer))
            .await
            .expect("level-fenced delete")
            .is_none(),
        "an editor grant survives a delete fenced to viewer"
    );
    let deleted = query_cell_grant_delete(&client, created.id, Some(CellGrantLevel::Editor))
        .await
        .expect("grant delete")
        .expect("returned row");
    assert_eq!(deleted.id, created.id);
    assert!(
        query_cell_grant_get(&client, created.id)
            .await
            .expect("get after delete")
            .is_none()
    );
}

#[tokio::test]
async fn grant_role_shape_lists_on_its_cell() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let cell_a = seed_cell(&pool, owner).await;
    let cell_b = seed_cell(&pool, owner).await;
    let scope = Uuid::new_v4();

    let role_principal = CellGrantPrincipalInput::Role {
        role: "teacher".to_owned(),
        scope_id: Some(scope),
    };
    let g_a = query_cell_grant_create(
        &client,
        cell_a,
        CellGrantLevel::Viewer,
        &role_principal,
        Some(owner),
    )
    .await
    .expect("role grant a");
    assert_eq!(g_a.role.as_deref(), Some("teacher"));
    assert_eq!(g_a.scope_id, Some(scope));
    assert!(g_a.actor_id.is_none());
    query_cell_grant_create(
        &client,
        cell_b,
        CellGrantLevel::Editor,
        &role_principal,
        Some(owner),
    )
    .await
    .expect("role grant b");

    for (cell, level) in [
        (cell_a, CellGrantLevel::Viewer),
        (cell_b, CellGrantLevel::Editor),
    ] {
        let listed = query_cell_grant_list_for_cell(&client, cell, None, None)
            .await
            .expect("list_for_cell")
            .into_iter()
            .map(|(row, _)| row)
            .collect::<Vec<_>>();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].level, level);
        assert_eq!(listed[0].role.as_deref(), Some("teacher"));
    }
}

#[tokio::test]
async fn grants_for_caller_in_cells_matches_actor_and_role() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let viewer = seed_actor(&pool, "viewer").await;
    let stranger = seed_actor(&pool, "stranger").await;
    let cell_a = seed_cell(&pool, owner).await;
    let cell_b = seed_cell(&pool, owner).await;
    let scope = Uuid::new_v4();

    // cell_a: actor-shaped grant to viewer; cell_b: role-shaped grant the
    // viewer holds via a (teacher, scope) role-grant.
    query_cell_grant_create(
        &client,
        cell_a,
        CellGrantLevel::Viewer,
        &CellGrantPrincipalInput::Actor { actor_id: viewer },
        Some(owner),
    )
    .await
    .expect("actor grant");
    query_cell_grant_create(
        &client,
        cell_b,
        CellGrantLevel::Editor,
        &CellGrantPrincipalInput::Role {
            role: "teacher".to_owned(),
            scope_id: Some(scope),
        },
        Some(owner),
    )
    .await
    .expect("role grant");

    // The viewer (actor + the teacher@scope role-grant) is admitted to both.
    let caller = CellCaller::for_actor(viewer, [("teacher", Some(scope))]);
    let matched = query_cell_grants_for_caller_in_cells(&client, &[cell_a, cell_b], &caller)
        .await
        .expect("caller-matched");
    assert_eq!(matched.len(), 2, "actor grant + role-admitted grant");

    // A stranger with no role-grants matches neither grant.
    let none = query_cell_grants_for_caller_in_cells(
        &client,
        &[cell_a, cell_b],
        &CellCaller::for_actor(stranger, []),
    )
    .await
    .expect("stranger");
    assert!(none.is_empty(), "no actor grant, no role admit");

    // Empty cell-id input short-circuits to empty.
    assert!(
        query_cell_grants_for_caller_in_cells(&client, &[], &caller)
            .await
            .expect("empty")
            .is_empty()
    );
}

// -- cell_field -------------------------------------------------------------

#[tokio::test]
async fn field_set_upserts_and_soft_delete_filters() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let source = seed_cell(&pool, owner).await;
    let target_a = seed_cell(&pool, owner).await;
    let target_b = seed_cell(&pool, owner).await;

    let row = query_cell_field_set(&client, source, "author", target_a)
        .await
        .expect("field set");
    assert_eq!(row.target_id, target_a);

    // Re-set the same name → re-points target (UPSERT on (source, name)).
    let repointed = query_cell_field_set(&client, source, "author", target_b)
        .await
        .expect("field re-set");
    assert_eq!(repointed.target_id, target_b);

    query_cell_field_set(&client, source, "cover", target_a)
        .await
        .expect("second field");

    // Forward list is name-ordered; both targets active.
    let fwd =
        query_cell_field_list_for_source(&client, &CellCaller::Unrestricted, source, None, None)
            .await
            .expect("list_for_source");
    assert_eq!(fwd.len(), 2);
    assert_eq!(fwd[0].name, "author");
    assert_eq!(fwd[1].name, "cover");

    // Reverse list: target_a is pointed at by `cover` only now.
    let rev =
        query_cell_field_list_for_target(&client, &CellCaller::Unrestricted, target_a, None, None)
            .await
            .expect("list_for_target")
            .into_iter()
            .map(|(row, _)| row)
            .collect::<Vec<_>>();
    assert_eq!(rev.len(), 1);
    assert_eq!(rev[0].name, "cover");
    // `limit` caps the reverse list too
    query_cell_field_set(&client, source, "badge", target_a)
        .await
        .expect("third field");
    let rev_all =
        query_cell_field_list_for_target(&client, &CellCaller::Unrestricted, target_a, None, None)
            .await
            .expect("list_for_target unbounded")
            .into_iter()
            .map(|(row, _)| row)
            .collect::<Vec<_>>();
    assert_eq!(rev_all.len(), 2);
    let rev_page = query_cell_field_list_for_target(
        &client,
        &CellCaller::Unrestricted,
        target_a,
        Some(1),
        None,
    )
    .await
    .expect("list_for_target limited")
    .into_iter()
    .map(|(row, _)| row)
    .collect::<Vec<_>>();
    assert_eq!(rev_page.len(), 1);
    assert_eq!(rev_page[0].name, rev_all[0].name, "the oldest field first");
    query_cell_field_remove(&client, source, "badge")
        .await
        .expect("drop the third field");

    // Soft-delete target_b → `author` edge drops from the forward list
    // (the JOIN filters `deleted_at IS NULL` on the target).
    query_cell_delete(&client, target_b, Some(owner))
        .await
        .expect("soft delete target_b");
    let fwd_after =
        query_cell_field_list_for_source(&client, &CellCaller::Unrestricted, source, None, None)
            .await
            .expect("list after delete");
    assert_eq!(fwd_after.len(), 1);
    assert_eq!(fwd_after[0].name, "cover");

    // Delete returns the prior row; idempotent on a missing name.
    let deleted = query_cell_field_remove(&client, source, "cover")
        .await
        .expect("field delete")
        .expect("returned row");
    assert_eq!(deleted.target_id, target_a);
    assert!(
        query_cell_field_remove(&client, source, "cover")
            .await
            .expect("idempotent delete")
            .is_none()
    );
}

#[tokio::test]
async fn field_forward_list_cursor_and_limit() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let source = seed_cell(&pool, owner).await;
    let target = seed_cell(&pool, owner).await;
    for name in ["a", "b", "c", "d"] {
        query_cell_field_set(&client, source, name, target)
            .await
            .expect("set");
    }
    let page =
        query_cell_field_list_for_source(&client, &CellCaller::Unrestricted, source, Some(2), None)
            .await
            .expect("limited");
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].name, "a");
    assert_eq!(page[1].name, "b");
    // Cursor: names strictly after "b".
    let next = query_cell_field_list_for_source(
        &client,
        &CellCaller::Unrestricted,
        source,
        Some(2),
        Some("b"),
    )
    .await
    .expect("cursor");
    assert_eq!(next[0].name, "c");
    assert_eq!(next[1].name, "d");
}

// -- cell_member --------------------------------------------------------------

#[tokio::test]
async fn item_insert_collision_move_delete() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let parent = seed_cell(&pool, owner).await;
    let child = seed_cell(&pool, owner).await;

    query_cell_member_insert(&client, parent, "a0", child)
        .await
        .expect("insert a0");
    // Duplicate (parent, position) → unique violation (23505).
    let collision = query_cell_member_insert(&client, parent, "a0", child).await;
    match collision {
        Err(fuz_cell::CellError::Db(e)) => assert!(is_pg_unique_violation(&e), "expected 23505"),
        other => panic!("expected unique violation, got {other:?}"),
    }

    // Move a0 → m0 (fresh slot) succeeds, returns the moved row.
    let moved = query_cell_member_move(&client, &CellCaller::Unrestricted, parent, "a0", "m0")
        .await
        .expect("move")
        .expect("row present");
    assert_eq!(moved.position, "m0");
    // Moving a missing source slot → None (raced delete).
    assert!(
        query_cell_member_move(&client, &CellCaller::Unrestricted, parent, "a0", "z9")
            .await
            .expect("move missing")
            .is_none()
    );

    // Delete returns the prior row; idempotent.
    let deleted = query_cell_member_remove(&client, parent, "m0")
        .await
        .expect("delete")
        .expect("returned row");
    assert_eq!(deleted.member_id, child);
    assert!(
        query_cell_member_remove(&client, parent, "m0")
            .await
            .expect("idempotent")
            .is_none()
    );
}

/// A move reaches only the slots the forward list shows its caller: a slot
/// whose child is private to someone else, or soft-deleted, matches nothing —
/// onto a free key and onto an occupied one alike, so no collision is tried —
/// while the child's owner and an unrestricted caller move it.
#[tokio::test]
async fn item_move_reaches_only_slots_the_caller_lists() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let stranger = seed_actor(&pool, "stranger").await;
    let parent = seed_cell(&pool, owner).await;
    let hidden = seed_cell(&pool, owner).await;
    let other = seed_cell(&pool, stranger).await;
    let tombstoned = seed_cell(&pool, stranger).await;
    query_cell_member_insert(&client, parent, "a0", hidden)
        .await
        .expect("insert a0");
    query_cell_member_insert(&client, parent, "b0", other)
        .await
        .expect("insert b0");
    query_cell_member_insert(&client, parent, "c0", tombstoned)
        .await
        .expect("insert c0");
    assert!(
        query_cell_delete(&client, tombstoned, Some(stranger))
            .await
            .expect("soft delete")
    );

    let stranger_view = CellCaller::for_actor(stranger, []);
    for (from, to) in [("a0", "m0"), ("a0", "b0"), ("c0", "m0"), ("c0", "b0")] {
        assert!(
            query_cell_member_move(&client, &stranger_view, parent, from, to)
                .await
                .expect("filtered move")
                .is_none(),
            "{from} -> {to}"
        );
    }
    // the tombstoned child's slot is unreachable even unrestricted
    assert!(
        query_cell_member_move(&client, &CellCaller::Unrestricted, parent, "c0", "m0")
            .await
            .expect("tombstoned move")
            .is_none()
    );
    // a visible slot onto an occupied key still collides
    match query_cell_member_move(&client, &stranger_view, parent, "b0", "a0").await {
        Err(fuz_cell::CellError::Db(e)) => assert!(is_pg_unique_violation(&e), "expected 23505"),
        other => panic!("expected unique violation, got {other:?}"),
    }

    let moved = query_cell_member_move(
        &client,
        &CellCaller::for_actor(owner, []),
        parent,
        "a0",
        "m0",
    )
    .await
    .expect("owner move")
    .expect("row present");
    assert_eq!(moved.member_id, hidden);
    let moved = query_cell_member_move(&client, &CellCaller::Unrestricted, parent, "m0", "a0")
        .await
        .expect("unrestricted move")
        .expect("row present");
    assert_eq!(moved.position, "a0");
}

#[tokio::test]
async fn item_lists_lex_order_cursor_and_soft_delete() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let parent = seed_cell(&pool, owner).await;
    let child_a = seed_cell(&pool, owner).await;
    let child_b = seed_cell(&pool, owner).await;

    // Insert out of lex order; the list must come back sorted by position.
    query_cell_member_insert(&client, parent, "c", child_a)
        .await
        .expect("c");
    query_cell_member_insert(&client, parent, "a", child_a)
        .await
        .expect("a");
    query_cell_member_insert(&client, parent, "b", child_b)
        .await
        .expect("b");

    let items =
        query_cell_member_list_for_list(&client, &CellCaller::Unrestricted, parent, None, None)
            .await
            .expect("list_for_parent");
    let positions: Vec<&str> = items.iter().map(|i| i.position.as_str()).collect();
    assert_eq!(positions, vec!["a", "b", "c"]);

    // Cursor + limit.
    let page = query_cell_member_list_for_list(
        &client,
        &CellCaller::Unrestricted,
        parent,
        Some(1),
        Some("a"),
    )
    .await
    .expect("cursor");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].position, "b");

    // Reverse list: child_a is at two positions under one parent.
    let rev =
        query_cell_member_list_for_member(&client, &CellCaller::Unrestricted, child_a, None, None)
            .await
            .expect("list_for_child")
            .into_iter()
            .map(|(row, _)| row)
            .collect::<Vec<_>>();
    assert_eq!(rev.len(), 2);
    // `limit` caps the reverse list too, oldest member first
    let rev_page = query_cell_member_list_for_member(
        &client,
        &CellCaller::Unrestricted,
        child_a,
        Some(1),
        None,
    )
    .await
    .expect("list_for_child limited")
    .into_iter()
    .map(|(row, _)| row)
    .collect::<Vec<_>>();
    assert_eq!(rev_page.len(), 1);
    assert_eq!(rev_page[0].position, rev[0].position);

    // Soft-delete child_b → its member drops from the forward list.
    query_cell_delete(&client, child_b, Some(owner))
        .await
        .expect("delete child_b");
    let after =
        query_cell_member_list_for_list(&client, &CellCaller::Unrestricted, parent, None, None)
            .await
            .expect("list after delete");
    assert_eq!(after.len(), 2);
    assert!(after.iter().all(|i| i.position != "b"));
}

// -- load_many --------------------------------------------------------------

#[tokio::test]
async fn load_many_returns_active_only() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let a = seed_cell(&pool, owner).await;
    let b = seed_cell(&pool, owner).await;
    query_cell_delete(&client, b, Some(owner))
        .await
        .expect("delete b");

    let loaded = query_cell_load_many(&client, &[a, b, Uuid::new_v4()])
        .await
        .expect("load_many");
    // Only `a` is active; `b` is tombstoned, the random id is absent.
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, a);
    assert!(
        query_cell_load_many(&client, &[])
            .await
            .expect("empty")
            .is_empty()
    );
}

#[tokio::test]
async fn load_many_within_weighs_each_slot_the_caller_sees() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let stranger = seed_actor(&pool, "stranger").await;
    let a = seed_cell(&pool, owner).await;
    let dead = seed_cell(&pool, owner).await;
    query_cell_delete(&client, dead, Some(owner))
        .await
        .expect("delete");
    let data = query_cell_get(&client, a).await.unwrap().unwrap().data;
    let one = query_cell_data_bytes(&client, &data).await.expect("bytes");
    let caller = CellCaller::for_actor(owner, []);
    // two slots of `a`, a tombstone, and an unknown id: `a` weighs twice and
    // loads once
    let ids = [a, a, dead, Uuid::new_v4()];

    let at_bound = query_cell_load_many_within(&client, &caller, &ids, one * 2)
        .await
        .expect("at the bound")
        .expect("the bound is inclusive");
    assert_eq!(at_bound.iter().map(|c| c.id).collect::<Vec<_>>(), [a]);
    assert!(
        query_cell_load_many_within(&client, &caller, &ids, one * 2 - 1)
            .await
            .expect("past the bound")
            .is_none()
    );
    // nothing to load is an empty set, never a refusal
    for (caller, ids) in [
        (&caller, &[][..]),
        (&caller, &[dead][..]),
        (&CellCaller::for_actor(stranger, []), &[a][..]),
    ] {
        assert!(
            query_cell_load_many_within(&client, caller, ids, 0)
                .await
                .expect("empty")
                .expect("not a refusal")
                .is_empty()
        );
    }
}

// -- cell_audit -------------------------------------------------------------

#[tokio::test]
async fn audit_list_by_cell_matches_each_metadata_key() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "actor").await;
    let cell = Uuid::new_v4();

    // Insert one audit row per cell-domain metadata key naming `cell`.
    for (i, key) in [
        "cell_id",
        "source_id",
        "new_id",
        "list_id",
        "member_id",
        "target_id",
    ]
    .iter()
    .enumerate()
    {
        let metadata = json!({ *key: cell, "n": i }).to_string();
        client
            .execute(
                "INSERT INTO audit_log (event_type, outcome, actor_id, metadata)
                 VALUES ($1, 'success', $2, $3::text::jsonb)",
                &[&format!("cell_event_{i}"), &actor, &metadata],
            )
            .await
            .expect("insert audit row");
    }
    // A row that names a different cell must NOT match.
    client
        .execute(
            "INSERT INTO audit_log (event_type, outcome, actor_id, metadata)
             VALUES ('other', 'success', $1, $2::text::jsonb)",
            &[&actor, &json!({ "cell_id": Uuid::new_v4() }).to_string()],
        )
        .await
        .expect("insert unrelated row");

    let events = query_audit_log_list_by_cell(&client, cell, None, 50)
        .await
        .expect("audit list");
    assert_eq!(events.len(), 6, "one match per cell-domain key");
    // Newest-first by seq (the last-inserted matching row leads).
    assert!(
        events.windows(2).all(|w| w[0].seq > w[1].seq),
        "must be ordered by seq DESC"
    );
    assert!(events.iter().all(|e| e.outcome == "success"));

    // Limit caps the page.
    let capped = query_audit_log_list_by_cell(&client, cell, None, 2)
        .await
        .expect("capped");
    assert_eq!(capped.len(), 2);
}

/// Insert `count` audit rows naming `cell` under `cell_id`.
async fn insert_cell_audit_rows(
    client: &deadpool_postgres::Object,
    actor: Uuid,
    cell: Uuid,
    event_type: &str,
    count: usize,
) {
    let metadata = json!({ "cell_id": cell }).to_string();
    for _ in 0..count {
        client
            .execute(
                "INSERT INTO audit_log (event_type, outcome, actor_id, metadata)
                 VALUES ($1, 'success', $2, $3::text::jsonb)",
                &[&event_type, &actor, &metadata],
            )
            .await
            .expect("insert audit row");
    }
}

/// `seq_before` is an exclusive keyset cursor: walking page by page with the
/// last `seq` reaches every row once, newest first, with no gap or repeat, and
/// a cursor of the oldest row's `seq` is an empty page.
#[tokio::test]
async fn audit_list_by_cell_pages_by_seq_before_without_gaps() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "actor").await;
    let cell = Uuid::new_v4();
    insert_cell_audit_rows(&client, actor, cell, "cell_update", 11).await;
    // interleaved rows naming another cell are skipped, not counted
    insert_cell_audit_rows(&client, actor, Uuid::new_v4(), "cell_update", 3).await;
    insert_cell_audit_rows(&client, actor, cell, "cell_update", 2).await;

    let all = query_audit_log_list_by_cell(&client, cell, None, 100)
        .await
        .expect("whole timeline");
    assert_eq!(all.len(), 13);

    let mut walked = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let page = query_audit_log_list_by_cell(&client, cell, cursor, 4)
            .await
            .expect("page");
        pages += 1;
        assert!(page.len() <= 4);
        if let (Some(before), Some(first)) = (cursor, page.first()) {
            assert!(first.seq < before, "the cursor is exclusive");
        }
        let Some(last) = page.last() else { break };
        cursor = Some(last.seq);
        walked.extend(page.iter().map(|e| e.seq));
    }
    assert_eq!(pages, 5, "four pages of rows, then the empty one");
    assert_eq!(
        walked,
        all.iter().map(|e| e.seq).collect::<Vec<_>>(),
        "the walk is the whole timeline, newest first, once each"
    );
    let oldest = all.last().expect("rows").seq;
    assert!(
        query_audit_log_list_by_cell(&client, cell, Some(oldest), 4)
            .await
            .expect("past the oldest")
            .is_empty()
    );
}

/// A flood of newer rows naming the cell no longer hides the older ones: the
/// first page fills with the flood, and the cursor still reaches every row
/// written before it.
#[tokio::test]
async fn audit_list_by_cell_reaches_rows_under_a_flood() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "actor").await;
    let cell = Uuid::new_v4();
    insert_cell_audit_rows(&client, actor, cell, "cell_create", 3).await;
    insert_cell_audit_rows(&client, actor, cell, "cell_field_set", 60).await;

    let first = query_audit_log_list_by_cell(&client, cell, None, 50)
        .await
        .expect("first page");
    assert_eq!(first.len(), 50);
    assert!(first.iter().all(|e| e.event_type == "cell_field_set"));

    let mut cursor = first.last().map(|e| e.seq);
    let mut older = Vec::new();
    while let Some(before) = cursor {
        let page = query_audit_log_list_by_cell(&client, cell, Some(before), 50)
            .await
            .expect("older page");
        cursor = page.last().map(|e| e.seq);
        older.extend(page);
    }
    assert_eq!(older.len(), 13);
    assert_eq!(
        older
            .iter()
            .filter(|e| e.event_type == "cell_create")
            .count(),
        3,
        "the rows under the flood stay reachable"
    );
}

#[tokio::test]
async fn reverse_lists_break_a_created_at_tie_by_the_edge_key() {
    let pool = fresh_db().await;
    let owner = seed_actor(&pool, "owner").await;
    let hub = seed_cell(&pool, owner).await;
    let mut ends = [seed_cell(&pool, owner).await, seed_cell(&pool, owner).await];
    ends.sort();
    let [low, high] = ends;
    let client = pool.get().await.expect("pool.get");
    // inserted against key order, then given one instant
    for end in [high, low] {
        for key in ["a2", "a1"] {
            query_cell_member_insert(&client, end, key, hub)
                .await
                .expect("member");
            query_cell_field_set(&client, end, key, hub)
                .await
                .expect("field");
        }
    }
    for table in ["cell_member", "cell_field"] {
        client
            .execute(
                &format!("UPDATE {table} SET created_at = '2026-01-01T00:00:00Z'"),
                &[],
            )
            .await
            .expect("tie the instants");
    }
    let expected = vec![
        (low, "a1".to_owned()),
        (low, "a2".to_owned()),
        (high, "a1".to_owned()),
        (high, "a2".to_owned()),
    ];
    let caller = CellCaller::Unrestricted;
    let items = query_cell_member_list_for_member(&client, &caller, hub, None, None)
        .await
        .expect("list_for_child")
        .into_iter()
        .map(|(row, _)| row)
        .collect::<Vec<_>>();
    assert_eq!(
        items
            .iter()
            .map(|i| (i.list_id, i.position.clone()))
            .collect::<Vec<_>>(),
        expected,
        "items: parent, then position"
    );
    let fields = query_cell_field_list_for_target(&client, &caller, hub, None, None)
        .await
        .expect("list_for_target")
        .into_iter()
        .map(|(row, _)| row)
        .collect::<Vec<_>>();
    assert_eq!(
        fields
            .iter()
            .map(|f| (f.source_id, f.name.clone()))
            .collect::<Vec<_>>(),
        expected,
        "fields: source, then name"
    );
}

/// `cell_member.position` and `cell_field.name` are collated `C` in the schema
/// itself, read through the snapshot the twins' parity gate compares, so a
/// dropped `COLLATE "C"` fails here on every engine, pglet included; a
/// default-collated column reads `None`. The twin's
/// `schema_introspect.db.test.ts` case.
#[tokio::test]
async fn relation_keys_are_collated_c_in_the_snapshot() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let snapshot = fuz_db::query_schema_snapshot(&client, "public", &[])
        .await
        .expect("snapshot");
    let column =
        |table: &str, name: &str| snapshot.tables[table].columns[name].collation_name.clone();
    assert_eq!(column("cell_member", "position").as_deref(), Some("C"));
    assert_eq!(column("cell_field", "name").as_deref(), Some("C"));
    assert_eq!(column("cell", "id"), None);
}
