//! PG-backed integration tests for the `fuz_cell` query layer.
//!
//! Exercises the raw SQL the unit tests can't reach: the JSONB
//! `::text`/`::jsonb` round-trip, the `to_char` timestamp projection, the
//! `CASE WHEN provided` partial update (including tri-state `path` clear),
//! which stamps a direct write moves, soft-delete freeing the partial-unique
//! `path`, the duplicate-`path` unique violation, and the first-cut
//! `cell_find` visibility predicate.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use crate::common;

use common::fresh_db;
use deadpool_postgres::GenericClient;
use fuz_cell::CellVisibility;
use fuz_cell::cell_access_sql::CellCaller;
use fuz_cell::cell_queries::{
    CELL_FIND_LIMIT_MAX, CellCreateQueryInput, CellFindParams, query_cell_bump_revision,
    query_cell_create, query_cell_create_with_id, query_cell_delete, query_cell_exists,
    query_cell_find, query_cell_find_by_kind, query_cell_get, query_cell_get_by_path,
    query_cell_id_by_path, query_cell_update,
};
use fuz_db::is_pg_unique_violation;
use fuz_testing::seed_actor;
use serde_json::json;
use uuid::Uuid;

/// `visibility` is one of two states: the column check `cell_visibility_check`
/// refuses a third, written past the typed binds.
#[tokio::test]
async fn visibility_check_refuses_a_third_state() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    client
        .execute(
            "INSERT INTO cell (data, visibility) VALUES ('{}', 'public'), ('{}', 'private')",
            &[],
        )
        .await
        .expect("the two states insert");
    let err = client
        .execute(
            "INSERT INTO cell (data, visibility) VALUES ('{}', 'unlisted')",
            &[],
        )
        .await
        .expect_err("a third state is refused");
    let message = err
        .as_db_error()
        .map_or_else(String::new, ToString::to_string);
    assert!(
        message.contains("cell_visibility_check"),
        "refused by another rule: {message}"
    );
}

/// An insert under a given id writes the row a random id's does, and answers
/// `None` with nothing written once a cell has the id, a deleted one included.
#[tokio::test]
async fn create_with_id_answers_none_when_the_id_is_taken() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "creator").await;
    let id = Uuid::new_v4();
    assert!(!query_cell_exists(&client, id).await.expect("exists"));

    let data = json!({"label": "first"});
    let input = CellCreateQueryInput {
        kind: Some("doc"),
        created_by: Some(actor),
        ..CellCreateQueryInput::new(&data)
    };
    let created = query_cell_create_with_id(&client, id, input)
        .await
        .expect("create")
        .expect("the id was free");
    assert_eq!(created.id, id);
    assert_eq!(created.data, data);
    assert_eq!(created.kind.as_deref(), Some("doc"));
    assert_eq!(created.visibility, CellVisibility::Private);
    assert_eq!(created.created_by, Some(actor));
    assert_eq!(created.revision, 0);

    let other = json!({"label": "second"});
    let again = CellCreateQueryInput::new(&other);
    let taken = query_cell_create_with_id(&client, id, again)
        .await
        .expect("a taken id is no error");
    assert!(taken.is_none());
    let kept = query_cell_get(&client, id)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(kept.data, data);

    query_cell_delete(&client, id).await.expect("delete");
    assert!(query_cell_exists(&client, id).await.expect("exists"));
    let taken = query_cell_create_with_id(&client, id, again)
        .await
        .expect("a deleted cell's id is no error");
    assert!(taken.is_none());
}

#[tokio::test]
async fn create_then_get_round_trips_wire_shape() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "creator").await;

    let data = json!({"label": "hi", "cover": "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"});
    let created = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("doc"),
            visibility: Some(CellVisibility::Public),
            path: Some("docs/intro"),
            created_by: Some(actor),
            ..CellCreateQueryInput::new(&data)
        },
    )
    .await
    .expect("create");

    assert_eq!(created.data, data);
    assert_eq!(created.kind.as_deref(), Some("doc"));
    assert_eq!(created.visibility, CellVisibility::Public);
    assert_eq!(created.path.as_deref(), Some("docs/intro"));
    assert_eq!(
        created.refs,
        Some(vec![
            "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()
        ])
    );
    assert_eq!(created.created_by, Some(actor));
    assert_eq!(created.updated_by, None);
    assert!(created.updated_at.is_none());
    assert!(created.deleted_at.is_none());
    assert_eq!(created.grant_count, 0);
    // Second-precision UTC ISO-8601, `Z`-suffixed.
    assert!(created.created_at.ends_with('Z'), "{}", created.created_at);
    assert_eq!(created.created_at.len(), "2026-01-01T00:00:00Z".len());

    let by_id = query_cell_get(&client, created.id)
        .await
        .expect("get by id")
        .expect("present");
    assert_eq!(by_id.id, created.id);

    let by_path = query_cell_get_by_path(&client, "docs/intro")
        .await
        .expect("get by path")
        .expect("present");
    assert_eq!(by_path.id, created.id);
    assert_eq!(
        query_cell_id_by_path(&client, "docs/intro")
            .await
            .expect("id by path"),
        Some(created.id)
    );
}

#[tokio::test]
async fn update_partial_keeps_then_clears_path() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "editor").await;

    let created = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("note"),
            path: Some("notes/a"),
            created_by: Some(actor),
            ..CellCreateQueryInput::new(&json!({"n": 1}))
        },
    )
    .await
    .expect("create");
    assert_eq!(created.visibility, CellVisibility::Private);

    // data-only update: `path` absent (None) keeps it; refs re-derived.
    let new_data = json!({"n": 2, "ref": "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"});
    let updated = query_cell_update(
        &client,
        created.id,
        Some(&new_data),
        None,
        None,
        Some(Some(actor)),
    )
    .await
    .expect("update")
    .expect("present");
    assert_eq!(updated.data, new_data);
    assert_eq!(
        updated.refs,
        Some(vec![
            "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()
        ])
    );
    assert_eq!(updated.path.as_deref(), Some("notes/a"));
    assert_eq!(updated.updated_by, Some(actor));
    assert!(updated.updated_at.is_some());

    // tri-state clear: Some(None) nulls the path.
    let cleared = query_cell_update(
        &client,
        created.id,
        None,
        None,
        Some(None),
        Some(Some(actor)),
    )
    .await
    .expect("clear path")
    .expect("present");
    assert_eq!(cleared.path, None);
    // data untouched by the clear.
    assert_eq!(cleared.data, new_data);

    // tri-state `updated_by`: absent keeps the last editor (an actor-less
    // write, a push hook's), while the content still moves `revision`;
    // `Some(None)` clears it.
    let kept = query_cell_update(
        &client,
        created.id,
        Some(&json!({"n": 3})),
        None,
        None,
        None,
    )
    .await
    .expect("actor-less update")
    .expect("present");
    assert_eq!(kept.updated_by, Some(actor));
    assert_eq!(kept.revision, cleared.revision + 1);
    let unstamped = query_cell_update(&client, created.id, None, None, None, Some(None))
        .await
        .expect("clear updated_by")
        .expect("present");
    assert_eq!(unstamped.updated_by, None);
    assert_eq!(unstamped.data, json!({"n": 3}));
    assert_eq!(unstamped.revision, kept.revision, "no content, no revision");

    assert!(
        query_cell_get_by_path(&client, "notes/a")
            .await
            .expect("get by path")
            .is_none(),
        "path freed after clear"
    );
    assert_eq!(
        query_cell_id_by_path(&client, "notes/a")
            .await
            .expect("id by path"),
        None,
        "no id for a freed path"
    );
}

/// The three stamps of a cell, a deleted one too: `revision`, whether
/// `updated_at` moved since [`create_written`], and `updated_by`.
async fn stamps(client: &impl GenericClient, id: Uuid) -> (i32, bool, Option<Uuid>) {
    let row = client
        .query_one(
            "SELECT revision, updated_at >= created_at, updated_by FROM cell WHERE id = $1",
            &[&id],
        )
        .await
        .expect("stamps");
    (row.get(0), row.get(1), row.get(2))
}

/// A cell last written long ago by `last_writer`, at revision `0`.
async fn create_written(client: &impl GenericClient, last_writer: Uuid) -> Uuid {
    let id = query_cell_create(client, CellCreateQueryInput::new(&json!({"n": 1})))
        .await
        .expect("create")
        .id;
    client
        .execute(
            "UPDATE cell SET updated_at = '2001-01-01T00:00:00Z', updated_by = $2 WHERE id = $1",
            &[&id, &last_writer],
        )
        .await
        .expect("an old write");
    id
}

/// `query_cell_update` moves `revision` and `updated_at` on `data` or `path`
/// alone, the value already there included, and writes `updated_by` when given.
#[tokio::test]
async fn update_moves_the_clock_on_content_alone() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    // no foreign key holds the stamp, so the writers need no actor row
    let (writer, last) = (Uuid::from_u128(0xa), Uuid::from_u128(0xb));
    let (same, other) = (json!({"n": 1}), json!({"n": 2}));
    let public = Some(CellVisibility::Public);
    let by = Some(Some(writer));
    // what, data, visibility, path, updated_by, whether the clock moves, the writer after
    let cases = [
        ("data", Some(&other), None, None, None, true, Some(last)),
        (
            "the same data",
            Some(&same),
            None,
            None,
            None,
            true,
            Some(last),
        ),
        (
            "data, by a writer",
            Some(&other),
            None,
            None,
            by,
            true,
            Some(writer),
        ),
        (
            "data, by nobody",
            Some(&other),
            None,
            None,
            Some(None),
            true,
            None,
        ),
        (
            "a path",
            None,
            None,
            Some(Some("stamps/a")),
            by,
            true,
            Some(writer),
        ),
        (
            "a path cleared",
            None,
            None,
            Some(None),
            by,
            true,
            Some(writer),
        ),
        (
            "data and visibility",
            Some(&other),
            public,
            None,
            None,
            true,
            Some(last),
        ),
        ("nothing", None, None, None, None, false, Some(last)),
        ("visibility", None, public, None, None, false, Some(last)),
        (
            "updated_by alone",
            None,
            None,
            None,
            by,
            false,
            Some(writer),
        ),
        (
            "updated_by alone, cleared",
            None,
            None,
            None,
            Some(None),
            false,
            None,
        ),
    ];
    for (what, data, visibility, path, updated_by, moves, after) in cases {
        let id = create_written(&client, last).await;
        query_cell_update(&client, id, data, visibility, path, updated_by)
            .await
            .expect("update")
            .expect("present");
        assert_eq!(
            stamps(&client, id).await,
            (i32::from(moves), moves, after),
            "{what}"
        );
    }
}

/// `query_cell_bump_revision` moves all three stamps of a live cell, and none
/// of a deleted one. The delete between leaves the last edit in the row.
#[tokio::test]
async fn bump_moves_the_three_stamps_and_a_delete_none() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let (writer, last) = (Uuid::from_u128(0xa), Uuid::from_u128(0xb));

    let untouched = create_written(&client, last).await;
    assert!(query_cell_delete(&client, untouched).await.expect("delete"));
    assert_eq!(stamps(&client, untouched).await, (0, false, Some(last)));

    let id = create_written(&client, last).await;
    let bumped = query_cell_bump_revision(&client, id, writer)
        .await
        .expect("bump");
    assert_eq!(bumped, Some(1));
    assert_eq!(stamps(&client, id).await, (1, true, Some(writer)));
    assert!(query_cell_delete(&client, id).await.expect("delete"));
    let bumped = query_cell_bump_revision(&client, id, last)
        .await
        .expect("bump a deleted cell");
    assert_eq!(bumped, None);
    assert_eq!(stamps(&client, id).await, (1, true, Some(writer)));
}

#[tokio::test]
async fn soft_delete_hides_row_and_is_idempotent() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "deleter").await;

    let created = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("x"),
            created_by: Some(actor),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("create");

    assert!(
        query_cell_delete(&client, created.id)
            .await
            .expect("delete"),
        "first delete tombstones"
    );
    assert!(
        query_cell_get(&client, created.id)
            .await
            .expect("get")
            .is_none(),
        "tombstoned row excluded from reads"
    );
    assert!(
        !query_cell_delete(&client, created.id)
            .await
            .expect("delete again"),
        "second delete matches nothing"
    );
}

#[tokio::test]
async fn path_reuse_allowed_after_soft_delete() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "reuser").await;

    let first = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("x"),
            path: Some("shared/path"),
            created_by: Some(actor),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("create first");
    query_cell_delete(&client, first.id)
        .await
        .expect("delete first");

    // The partial unique index excludes tombstones, so the path is free.
    let second = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("y"),
            path: Some("shared/path"),
            created_by: Some(actor),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("create second reuses freed path");
    assert_ne!(second.id, first.id);
    assert_eq!(second.path.as_deref(), Some("shared/path"));
}

#[tokio::test]
async fn duplicate_active_path_is_unique_violation() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let actor = seed_actor(&pool, "dupes").await;

    query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("x"),
            path: Some("taken"),
            created_by: Some(actor),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("create first");

    let err = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("y"),
            path: Some("taken"),
            created_by: Some(actor),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect_err("duplicate active path rejected");

    match err {
        fuz_cell::CellError::Db(e) => {
            assert!(is_pg_unique_violation(&e), "expected 23505, got {e:?}");
        }
        other @ (fuz_cell::CellError::Decode(_) | fuz_cell::CellError::DecodeJson { .. }) => {
            panic!("expected Db unique violation, got {other:?}")
        }
    }
}

#[tokio::test]
async fn find_visibility_predicate_filters_by_caller() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "owner").await;
    let stranger = seed_actor(&pool, "stranger").await;

    let private = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("secret"),
            visibility: Some(CellVisibility::Private),
            created_by: Some(owner),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("create private");
    let public = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("open"),
            visibility: Some(CellVisibility::Public),
            created_by: Some(owner),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("create public");

    let params = |actor: Option<Uuid>, is_admin: bool| CellFindParams {
        caller: match (actor, is_admin) {
            (_, true) => CellCaller::Unrestricted,
            (Some(actor), false) => CellCaller::for_actor(actor, []),
            (None, false) => CellCaller::Anonymous,
        },
        ..CellFindParams::new(50, 1_000_000)
    };

    // Anonymous: public only.
    let anon = query_cell_find(&client, &params(None, false))
        .await
        .expect("anon find");
    let anon_ids: Vec<_> = anon.iter().map(|c| c.cell.id).collect();
    assert!(anon_ids.contains(&public.id));
    assert!(!anon_ids.contains(&private.id), "private hidden from anon");

    // Owner: own private + public.
    let owner_ids: Vec<_> = query_cell_find(&client, &params(Some(owner), false))
        .await
        .expect("owner find")
        .iter()
        .map(|c| c.cell.id)
        .collect();
    assert!(owner_ids.contains(&public.id));
    assert!(owner_ids.contains(&private.id), "owner sees own private");

    // Stranger: public only (holds no grant).
    let stranger_ids: Vec<_> = query_cell_find(&client, &params(Some(stranger), false))
        .await
        .expect("stranger find")
        .iter()
        .map(|c| c.cell.id)
        .collect();
    assert!(stranger_ids.contains(&public.id));
    assert!(
        !stranger_ids.contains(&private.id),
        "stranger cannot see another's private cell"
    );

    // Admin: everything.
    let admin_ids: Vec<_> = query_cell_find(&client, &params(None, true))
        .await
        .expect("admin find")
        .iter()
        .map(|c| c.cell.id)
        .collect();
    assert!(admin_ids.contains(&public.id));
    assert!(admin_ids.contains(&private.id), "admin sees all");

    // `kind` filter matches the top-level `cell.kind` column (not `data`).
    let by_kind = query_cell_find(
        &client,
        &CellFindParams {
            kind: Some("open"),
            caller: CellCaller::Unrestricted,
            ..CellFindParams::new(50, 1_000_000)
        },
    )
    .await
    .expect("kind-filtered find");
    let kind_ids: Vec<_> = by_kind.iter().map(|c| c.cell.id).collect();
    assert!(
        kind_ids.contains(&public.id),
        "kind=open matches the open cell"
    );
    assert!(
        !kind_ids.contains(&private.id),
        "kind=open excludes the secret cell"
    );
}

#[tokio::test]
async fn find_by_kind_is_unbounded_newest_first_and_skips_tombstones() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let owner = seed_actor(&pool, "kind_owner").await;

    // Past the paged `CELL_FIND_LIMIT_MAX`, so a `limit: None` read that
    // silently inherited that cap would come back short.
    let total = usize::try_from(CELL_FIND_LIMIT_MAX).expect("cap fits usize") + 1;
    let mut created = Vec::with_capacity(total);
    for i in 0..total {
        created.push(
            query_cell_create(
                &client,
                CellCreateQueryInput {
                    kind: Some("bulk"),
                    visibility: Some(CellVisibility::Private),
                    path: Some(&format!("bulk/{i}")),
                    created_by: Some(owner),
                    ..CellCreateQueryInput::new(&json!({"n": i}))
                },
            )
            .await
            .expect("create bulk"),
        );
    }
    // A different kind that must never appear in the `bulk` listing.
    query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("other"),
            visibility: Some(CellVisibility::Private),
            created_by: Some(owner),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("create other");

    let all = query_cell_find_by_kind(&client, "bulk", None, 0)
        .await
        .expect("unbounded find");
    assert_eq!(all.len(), total, "no limit means no truncation");
    assert!(all.iter().all(|c| c.kind.as_deref() == Some("bulk")));
    // `created_at DESC` — ties on the second-precision column keep every row,
    // which is what the count above already pins; the boundary rows are what
    // the order claim rests on.
    let newest = all.first().expect("non-empty").created_at.clone();
    let oldest = all.last().expect("non-empty").created_at.clone();
    assert!(newest >= oldest, "newest first ({newest} then {oldest})");

    // Every row on one `created_at`, so only the `id` tiebreak orders them:
    // without it the unbounded order is the engine's, and a page boundary
    // between tied rows can repeat or skip one.
    client
        .execute(
            "UPDATE cell SET created_at = '2026-01-01T00:00:00Z' WHERE kind = 'bulk'",
            &[],
        )
        .await
        .expect("tie the timestamps");
    let all = query_cell_find_by_kind(&client, "bulk", None, 0)
        .await
        .expect("unbounded find, tied");
    assert!(
        all.windows(2).all(|pair| pair[0].id > pair[1].id),
        "tied rows order by `id DESC`"
    );

    // `limit` / `offset` page the same set.
    let page = query_cell_find_by_kind(&client, "bulk", Some(10), 5)
        .await
        .expect("paged find");
    assert_eq!(page.len(), 10);
    assert_eq!(page[0].id, all[5].id, "offset skips the first 5");
    // The tiebreak makes a page boundary between tied rows stable: paging one
    // row at a time walks the unbounded order.
    let mut walked = Vec::with_capacity(total);
    for offset in 0..i64::try_from(total).expect("a small count") {
        let page = query_cell_find_by_kind(&client, "bulk", Some(1), offset)
            .await
            .expect("one-row page");
        walked.extend(page.into_iter().map(|c| c.id));
    }
    let unbounded: Vec<_> = all.iter().map(|c| c.id).collect();
    assert_eq!(walked, unbounded, "each row once, in the unbounded order");

    // Tombstones are excluded, like every other read.
    query_cell_delete(&client, created[0].id)
        .await
        .expect("delete");
    let after = query_cell_find_by_kind(&client, "bulk", None, 0)
        .await
        .expect("find after delete");
    assert_eq!(after.len(), total - 1);
    assert!(!after.iter().any(|c| c.id == created[0].id));
}
