//! The cell-backed scope kind: `query_cell_live_of_kind` and the
//! [`CellScopeExists`] resolver over it — a scope exists while its cell is
//! live and of the kind's `cell.kind`. Twin of TS `cell_queries.scope.db.test.ts`.

mod common;

use common::fresh_db;
use fuz_auth::ScopeExists;
use fuz_cell::CellScopeExists;
use fuz_cell::cell_queries::{query_cell_create, query_cell_delete, query_cell_live_of_kind};
use fuz_db::ActionDb;
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn a_live_cell_of_the_kind_is_a_scope() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let space = query_cell_create(
        &client,
        &json!({}),
        Some("space"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("create")
    .id;
    let note = query_cell_create(
        &client,
        &json!({}),
        Some("note"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("create")
    .id;
    let unkinded = query_cell_create(
        &client,
        &json!({}),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("create")
    .id;
    let exists = CellScopeExists::new("space");
    let db = ActionDb::Pool(&client);
    let check = |id: Uuid| exists.exists(id, &db);

    assert!(check(space).await.expect("read"));
    assert!(
        query_cell_live_of_kind(&client, space, "space")
            .await
            .expect("read")
    );
    assert!(!check(note).await.expect("read"), "another kind");
    assert!(!check(unkinded).await.expect("read"), "no kind");
    assert!(!check(Uuid::new_v4()).await.expect("read"), "no cell");
    query_cell_delete(&client, space, None)
        .await
        .expect("delete");
    assert!(!check(space).await.expect("read"), "a soft-deleted cell");
}
