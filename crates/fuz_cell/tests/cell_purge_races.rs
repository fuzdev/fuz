//! A cell write naming an actor while that actor's account is purged, against
//! a live database.
//!
//! `cell.created_by`, `cell.updated_by` and `cell_grant.granted_by` carry no
//! foreign key, so a write naming a purged actor neither waits on the purge
//! nor fails after it, and the purge's cascade writes no cell. The purge is its
//! account `DELETE` (`query_purge_account`). Across an edit its cascade is
//! pinned by a third transaction holding the purged actor's grant; across a
//! create, the create is held uncommitted.
//!
//! Twin of `fuz_app`'s `src/test/db/cell_queries.races.db.test.ts`.

use crate::common;

use common::{fresh_db, fresh_postgres_db};
use fuz_auth::ROLE_ADMIN;
use fuz_auth::account_queries::query_purge_account;
use fuz_cell::cell_access_sql::CellAccess;
use fuz_cell::cell_grant_queries::query_cell_grant_create;
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_queries::{
    CellCreateQueryInput, query_cell_access_for_caller, query_cell_create, query_cell_get,
    query_cell_update,
};
use fuz_testing::{
    grant_role, request_actor_context, seed_account_actor, seed_actor, until_lock_waiters,
    until_lock_waiters_or,
};
use serde_json::json;

/// An owner's first edit of their own cell across their purge: both commit.
///
/// The owner's grant pinned, so the purge waits in its cascade, past its
/// delete of the owner's actor; the edit then writes the cell and stamps
/// `updated_by` with the owner's actor. With foreign keys on the two columns,
/// the edit would wait on the deleted actor while holding the cell, whose
/// `created_by` the cascade would then set null: a deadlock. They have none, so
/// both commit and both columns keep the purged actor's id. Twin of the TS case.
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
    assert_eq!(
        after.created_by,
        Some(owner),
        "the byline keeps the purged actor's id"
    );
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

/// A cell by a creator purged after its request was authorized is written, its
/// `created_by` naming the purged actor: the column carries no foreign key for
/// the insert to fail on (`23503`). Its byline is nobody's, so its editor still
/// edits it and only a global admin manages it. Twin of the TS case.
#[tokio::test]
async fn a_cell_by_a_purged_creator_is_written() {
    let pool = fresh_db().await;
    let (creator_account, creator) = seed_account_actor(&pool, "cell_race_creator").await;
    let editor = seed_actor(&pool, "cell_race_editor").await;
    let client = pool.get().await.unwrap();
    query_purge_account(&client, &creator_account)
        .await
        .unwrap()
        .expect("the creator is purged");

    let cell = query_cell_create(
        &client,
        CellCreateQueryInput {
            kind: Some("note"),
            created_by: Some(creator),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .expect("the cell is written");
    assert_eq!(cell.created_by, Some(creator), "the byline is kept");

    query_cell_grant_create(
        &client,
        cell.id,
        CellGrantLevel::Editor,
        &CellGrantPrincipalInput::Actor { actor_id: editor },
        None,
    )
    .await
    .expect("the grant");
    let access = async || {
        let auth = request_actor_context(&client, editor).await;
        query_cell_access_for_caller(&client, Some(&auth), cell.id)
            .await
            .unwrap()
    };
    assert_eq!(access().await, Some(CellAccess::Edit), "the editor edits");
    grant_role(&pool, editor, ROLE_ADMIN).await;
    assert_eq!(access().await, Some(CellAccess::Manage), "an admin manages");
}

/// A purge across an uncommitted create by the account: neither waits, both
/// commit, and the cell keeps the purged actor's id.
///
/// With a foreign key on `created_by`, the insert would hold the creator's
/// actor row and the purge would wait on it, then set the committed cell's
/// byline null. Twin of the TS case.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_purge_across_an_uncommitted_create_by_the_account_both_commit() {
    let pool = fresh_postgres_db().await;
    let (creator_account, creator) = seed_account_actor(&pool, "cell_race_creating").await;
    let mut create_client = pool.get().await.unwrap();
    let create = create_client.transaction().await.unwrap();
    let cell = query_cell_create(
        &create,
        CellCreateQueryInput {
            kind: Some("note"),
            created_by: Some(creator),
            ..CellCreateQueryInput::new(&json!({}))
        },
    )
    .await
    .unwrap();

    let purged = std::sync::atomic::AtomicBool::new(false);
    let purge = async {
        let client = pool.get().await.unwrap();
        let result = query_purge_account(&client, &creator_account).await;
        purged.store(true, std::sync::atomic::Ordering::SeqCst);
        result
    };
    let commit = async {
        let waited = until_lock_waiters_or(
            &pool,
            1,
            || purged.load(std::sync::atomic::Ordering::SeqCst),
            "the purge neither waits nor finishes",
        )
        .await;
        create.commit().await.unwrap();
        waited
    };
    let (purge, waited) = tokio::join!(purge, commit);
    assert!(!waited, "the purge waits on the uncommitted create");
    purge.expect("the purge").expect("the creator is purged");

    let client = pool.get().await.unwrap();
    let after = query_cell_get(&client, cell.id)
        .await
        .unwrap()
        .expect("the cell stands");
    assert_eq!(after.created_by, Some(creator));
}
