//! A cell write naming an actor while that actor's account is purged, against
//! a live database.
//!
//! The provenance stamps `cell.updated_by` and `cell_grant.granted_by` carry
//! no foreign key, so a write stamping a purged actor neither waits on the
//! purge nor fails after it, and the purge's cascade never writes a stamp. The
//! purge is its account `DELETE` (`query_purge_account`), its cascade pinned by
//! a third transaction holding the purged actor's grant, a row it reaches
//! before any cell row.
//!
//! Twin of `fuz_app`'s `src/test/db/cell_queries.races.db.test.ts`.

use crate::common;

use common::{fresh_db, fresh_postgres_db};
use fuz_auth::account_queries::query_purge_account;
use fuz_cell::cell_grant_queries::query_cell_grant_create;
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_queries::{
    CellCreateQueryInput, query_cell_create, query_cell_get, query_cell_update,
};
use fuz_testing::{
    grant_role, seed_account_actor, seed_actor, until_lock_waiters, until_lock_waiters_or,
};
use serde_json::json;

/// An owner's first edit of their own cell across their purge: both commit.
///
/// The owner's grant pinned, so the purge waits in its cascade, past its
/// delete of the owner's actor; the edit then writes the cell and stamps
/// `updated_by` with the owner's actor. With a foreign key on the stamp, the
/// edit waited on the deleted actor while holding the cell, whose `created_by`
/// the cascade then set null: a deadlock. The stamp has none, so the edit
/// commits, the cascade sets `created_by` null after it (the owner keeps its
/// foreign key), and `updated_by` keeps the purged actor's id. Twin of the TS
/// case.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn an_owners_first_edit_of_their_cell_across_their_purge_both_commit() {
    let pool = fresh_postgres_db().await;
    let (owner_account, owner) = seed_account_actor(&pool, "cell_race_owner").await;
    // the row the pin holds
    let pinned = grant_role(&pool, owner, "cell_race_role").await;
    let client = pool.get().await.unwrap();
    let cell = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("note"),
            created_by: Some(owner),
            ..CellCreateQueryInput::new(&json!({"v": 1}))
        },
    )
    .await
    .unwrap();
    assert_eq!(cell.updated_by, None, "the owner's edit is the first");
    drop(client);

    let mut pin_client = pool.get().await.unwrap();
    let pin = pin_client.transaction().await.unwrap();
    pin.execute(
        "SELECT id FROM role_grant WHERE id = $1 FOR UPDATE",
        &[&pinned],
    )
    .await
    .unwrap();
    let edited = std::sync::atomic::AtomicBool::new(false);
    let purge = async {
        let mut client = pool.get().await.unwrap();
        let tx = client.transaction().await.unwrap();
        let purged = query_purge_account(&tx, &owner_account).await;
        match purged {
            Ok(_) => tx.commit().await,
            Err(e) => Err(e),
        }
    };
    let edit_then_release = async {
        until_lock_waiters(&pool, 1, "the purge waits on the pinned grant").await;
        let edit = async {
            let mut client = pool.get().await.unwrap();
            let tx = client.transaction().await.unwrap();
            let result = query_cell_update(
                &tx,
                cell.id,
                Some(&json!({"v": 2})),
                None,
                None,
                Some(Some(owner)),
            )
            .await;
            let result = match result {
                Ok(row) => tx.commit().await.map(|()| row).map_err(Into::into),
                Err(e) => Err(e),
            };
            edited.store(true, std::sync::atomic::Ordering::SeqCst);
            result
        };
        let release = async {
            until_lock_waiters_or(
                &pool,
                2,
                || edited.load(std::sync::atomic::Ordering::SeqCst),
                "the edit neither waits nor finishes",
            )
            .await;
            pin.commit().await.unwrap();
        };
        let (edit, ()) = tokio::join!(edit, release);
        edit
    };
    let (purged, edit) = tokio::join!(purge, edit_then_release);
    purged.expect("the purge");
    let edit = edit.expect("the edit").expect("the cell is live");
    assert_eq!(edit.updated_by, Some(owner), "the edit stamped the owner");

    let client = pool.get().await.unwrap();
    let after = query_cell_get(&client, cell.id)
        .await
        .unwrap()
        .expect("the cell stands");
    assert_eq!(after.created_by, None, "the cascade set the owner null");
    assert_eq!(
        after.updated_by,
        Some(owner),
        "the stamp keeps the purged actor's id"
    );
    assert_eq!(after.data, json!({"v": 2}), "the edit stands");
}

/// A cell grant by a granter purged after its request was authorized is
/// written, its `granted_by` naming the purged actor: the stamp carries no
/// foreign key for the insert to fail on (`23503`). Twin of the TS case.
#[tokio::test]
async fn a_cell_grant_by_a_purged_granter_is_written() {
    let pool = fresh_db().await;
    let (granter_account, granter) = seed_account_actor(&pool, "cell_race_granter").await;
    let grantee = seed_actor(&pool, "cell_race_grantee").await;
    let client = pool.get().await.unwrap();
    let cell = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("note"),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .unwrap();
    query_purge_account(&client, &granter_account)
        .await
        .unwrap()
        .expect("the granter is purged");

    let grant = query_cell_grant_create(
        &client,
        cell.id,
        CellGrantLevel::Viewer,
        &CellGrantPrincipalInput::Actor { actor_id: grantee },
        Some(granter),
    )
    .await
    .expect("the grant is written");
    assert_eq!(
        grant.granted_by,
        Some(granter),
        "the stamp names the purged granter"
    );
}
