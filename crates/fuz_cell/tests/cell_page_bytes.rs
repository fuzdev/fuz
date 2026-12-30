//! The pages of whole cells that end where their `data` passes a bound:
//! `query_cell_find`, and `query_cell_load_many_in_order` behind `with_cells`.
//!
//! The model is the definition: the longest prefix of the matching rows, in
//! the page's order, whose `data` is within the bound, or the first row when
//! it alone is past it.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::collections::{BTreeSet, HashMap};

use crate::common::fresh_db;
use deadpool_postgres::GenericClient;
use fuz_cell::cell_access_sql::CellCaller;
use fuz_cell::cell_grant_queries::query_cell_grant_create;
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_queries::{
    CellCreateQueryInput, CellFindParams, query_cell_create, query_cell_data_bytes,
    query_cell_delete, query_cell_find, query_cell_load_many_in_order,
};
use fuz_cell::cell_schema::CellFindOrderBy;
use fuz_db::find_page::FindPageDirection;
use fuz_testing::seed_actor;
use serde_json::json;
use uuid::Uuid;

/// Seed a cell whose `data` is `bytes` of jsonb text, and check that it is.
async fn seed_sized_cell<C: GenericClient>(client: &C, created_by: Uuid, bytes: usize) -> Uuid {
    let room = bytes - r#"{"s": ""}"#.len();
    // two bytes a character, so a bound that counted characters would differ
    let data = json!({"s": "é".repeat(room / 2) + &"x".repeat(room % 2)});
    assert_eq!(
        query_cell_data_bytes(client, &data).await.unwrap(),
        i64::try_from(bytes).unwrap()
    );
    let input = CellCreateQueryInput {
        created_by: Some(created_by),
        ..CellCreateQueryInput::new(&data)
    };
    query_cell_create(client, input).await.unwrap().id
}

/// How many of `sizes` a page holds: the longest prefix within `max`, and at
/// least one.
fn model_page_length(sizes: &[i64], max: i64) -> usize {
    let mut total = 0;
    let within = sizes
        .iter()
        .take_while(|size| {
            total += *size;
            total <= max
        })
        .count();
    within.max(1).min(sizes.len())
}

/// The bounds worth asking of `sizes`: each prefix's total, one either side of
/// it, and 0.
fn edge_bounds(sizes: &[i64]) -> BTreeSet<i64> {
    let mut bounds = BTreeSet::from([0]);
    let mut total = 0;
    for size in sizes {
        total += size;
        bounds.extend([total - 1, total, total + 1]);
    }
    bounds
}

/// The page the model gives of `window`, each row with the id after it.
fn model_page(window: &[Uuid], sizes: &HashMap<Uuid, i64>, max: i64) -> Vec<(Uuid, Option<Uuid>)> {
    let window_sizes: Vec<i64> = window.iter().map(|id| sizes[id]).collect();
    let length = model_page_length(&window_sizes, max);
    (0..length)
        .map(|i| (window[i], window.get(i + 1).copied()))
        .collect()
}

#[derive(Clone, Copy, PartialEq)]
enum View {
    Own,
    Granted,
    Hidden,
}

#[tokio::test]
async fn a_find_gives_the_longest_prefix_within_the_bound_in_every_order() {
    use View::{Granted, Hidden, Own};
    let pool = fresh_db().await;
    let client = pool.get().await.unwrap();
    let own = seed_actor(&pool, "own").await;
    let other = seed_actor(&pool, "other").await;

    // bytes, then `created_at` and `updated_at` in seconds, with ties that only
    // the id orders
    let seeds: [(usize, i32, Option<i32>, View); 9] = [
        (20, 1, None, Own),
        (35, 2, Some(9), Granted),
        (5000, 2, None, Hidden),
        (300, 2, None, Granted),
        (21, 3, Some(3), Own),
        (5000, 3, Some(9), Hidden),
        (64, 3, Some(9), Granted),
        (10, 4, None, Granted),
        (47, 5, None, Own),
    ];
    let mut sizes = HashMap::new();
    let mut cells = Vec::new();
    for (bytes, created, updated, view) in seeds {
        let owner = if view == Own { own } else { other };
        let id = seed_sized_cell(&client, owner, bytes).await;
        if view == Granted {
            let principal = CellGrantPrincipalInput::Actor { actor_id: own };
            query_cell_grant_create(&client, id, CellGrantLevel::Viewer, &principal, Some(other))
                .await
                .unwrap();
        }
        client
            .execute(
                "UPDATE cell SET
                   created_at = '2026-01-01T00:00:00Z'::timestamptz + $2::int * INTERVAL '1 second',
                   updated_at = '2026-01-01T00:00:00Z'::timestamptz + $3::int * INTERVAL '1 second'
                 WHERE id = $1",
                &[&id, &created, &updated],
            )
            .await
            .unwrap();
        sizes.insert(id, i64::try_from(bytes).unwrap());
        cells.push((id, created, updated.unwrap_or(created), view));
    }

    let mut cut_short = 0;
    for shared_with_caller_only in [false, true] {
        for order_by in [CellFindOrderBy::CreatedAt, CellFindOrderBy::UpdatedAt] {
            for order_direction in [FindPageDirection::Asc, FindPageDirection::Desc] {
                let mut listed: Vec<(i32, Uuid)> = cells
                    .iter()
                    .filter(|(_, _, _, view)| match view {
                        Own => !shared_with_caller_only,
                        Granted => true,
                        Hidden => false,
                    })
                    .map(|&(id, created, updated, _)| match order_by {
                        CellFindOrderBy::CreatedAt => (created, id),
                        CellFindOrderBy::UpdatedAt => (updated, id),
                    })
                    .collect();
                listed.sort_unstable();
                if order_direction == FindPageDirection::Desc {
                    listed.reverse();
                }
                let expected: Vec<Uuid> = listed.into_iter().map(|(_, id)| id).collect();
                let expected_sizes: Vec<i64> = expected.iter().map(|id| sizes[id]).collect();

                for data_bytes_max in edge_bounds(&expected_sizes) {
                    for limit in [2, 4, 100] {
                        // every page, each after the last row of the one before
                        let mut after = None;
                        let mut given = 0;
                        while given < expected.len() {
                            let params = CellFindParams {
                                caller: CellCaller::for_actor(own, []),
                                shared_with_caller_only,
                                order_by,
                                order_direction,
                                after: after.take(),
                                ..CellFindParams::new(i64::try_from(limit).unwrap(), data_bytes_max)
                            };
                            let rows = query_cell_find(&client, &params).await.unwrap();
                            let window = &expected[given..expected.len().min(given + limit)];
                            assert_eq!(
                                rows.iter()
                                    .map(|r| (r.cell.id, r.page_next_id))
                                    .collect::<Vec<_>>(),
                                model_page(window, &sizes, data_bytes_max),
                                "{params:?} after {given}"
                            );
                            if rows.len() < window.len() {
                                cut_short += 1;
                            }
                            given += rows.len();
                            after = rows.into_iter().next_back().map(|r| r.position);
                        }
                    }
                }
            }
        }
    }
    assert!(cut_short > 0, "no page ended at the bound");
}

#[tokio::test]
async fn a_find_with_nothing_to_list_gives_no_row() {
    let pool = fresh_db().await;
    let client = pool.get().await.unwrap();
    let params = CellFindParams::new(100, 1_000_000);
    assert!(query_cell_find(&client, &params).await.unwrap().is_empty());
}

#[tokio::test]
async fn an_in_order_load_keeps_the_order_given_each_cell_once() {
    let pool = fresh_db().await;
    let client = pool.get().await.unwrap();
    let own = seed_actor(&pool, "own").await;
    let other = seed_actor(&pool, "other").await;
    let caller = CellCaller::for_actor(own, []);
    let a = seed_sized_cell(&client, own, 40).await;
    let b = seed_sized_cell(&client, own, 25).await;
    let c = seed_sized_cell(&client, own, 300).await;
    let d = seed_sized_cell(&client, own, 12).await;
    let hidden = seed_sized_cell(&client, other, 5000).await;
    let dead = seed_sized_cell(&client, own, 5000).await;
    assert!(query_cell_delete(&client, dead).await.unwrap());
    let unknown = Uuid::new_v4();
    let sizes = HashMap::from([(a, 40), (b, 25), (c, 300), (d, 12)]);

    // neither the order they were created in nor its reverse
    let ids = [hidden, c, dead, a, c, unknown, d, a, b, hidden];
    let expected = [c, a, d, b];
    for max in edge_bounds(&[300, 40, 12, 25]) {
        let rows = query_cell_load_many_in_order(&client, &caller, &ids, max)
            .await
            .unwrap();
        assert_eq!(
            rows.iter()
                .map(|r| (r.cell.id, r.page_next_id))
                .collect::<Vec<_>>(),
            model_page(&expected, &sizes, max),
            "bound {max}"
        );
    }
    for ids in [&[][..], &[hidden, dead]] {
        let rows = query_cell_load_many_in_order(&client, &caller, ids, 1000)
            .await
            .unwrap();
        assert!(rows.is_empty(), "{ids:?}");
    }
}
