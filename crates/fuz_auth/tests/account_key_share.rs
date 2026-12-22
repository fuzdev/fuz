//! The account-row lock contract's promise to consumers, on PostgreSQL: no
//! spine writer's lock on an account row conflicts with `FOR KEY SHARE`
//! except a purge's, so a consumer holding it (cord's invite accept) waits
//! behind no login, password change, invite or grant create, revoke, soft
//! delete, or offer, and is waited out by a purge. See `fuz_auth::account_queries`' module doc.
//!
//! PostgreSQL only — pglet's row-lock modes aren't what's under test.

use fuz_auth::account_queries::{
    query_account_lock_for_offer_accept, query_account_lock_for_purge,
    query_account_lock_for_revoke, query_account_lock_live, query_account_lock_live_many,
    query_account_lock_live_parties, query_account_lock_verified, query_account_soft_delete,
    query_update_account_password,
};
use fuz_testing::seed_account_actor;
use tokio_postgres::error::SqlState;

use crate::common;
use common::fresh_postgres_db;

#[tokio::test]
#[ignore = "postgres-only: row-lock mode conflicts under lock_timeout"]
async fn key_share_blocks_only_the_purge() {
    let pool = fresh_postgres_db().await;
    let (account, actor) = seed_account_actor(&pool, "key_share_held").await;
    let (other, _) = seed_account_actor(&pool, "key_share_other").await;

    let password_hash: String = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT password_hash FROM account WHERE id = $1",
            &[&account],
        )
        .await
        .unwrap()
        .get(0);

    let mut holder_client = pool.get().await.unwrap();
    let holder = holder_client.transaction().await.unwrap();
    holder
        .query_one(
            "SELECT id FROM account WHERE id = $1 FOR KEY SHARE",
            &[&account],
        )
        .await
        .unwrap();

    let accounts = [account];
    // each writer in a transaction of its own, rolled back, that would fail
    // with 55P03 were it to wait on the held lock
    let mut client = pool.get().await.unwrap();
    macro_rules! must_not_wait {
        ($label:literal, |$tx:ident| $body:expr) => {{
            let $tx = client.transaction().await.unwrap();
            $tx.execute("SET LOCAL lock_timeout = '1s'", &[])
                .await
                .unwrap();
            $body.await.expect($label);
            $tx.rollback().await.unwrap();
        }};
    }
    must_not_wait!("login / token mint", |tx| query_account_lock_live(
        &tx, &account
    ));
    must_not_wait!("grant revoke", |tx| query_account_lock_for_revoke(
        &tx, &actor
    ));
    must_not_wait!("offer create", |tx| query_account_lock_live_parties(
        &tx,
        &[account],
        &[]
    ));
    must_not_wait!("offer accept", |tx| query_account_lock_for_offer_accept(
        &tx, &account, &other
    ));
    must_not_wait!("login / password change verify", |tx| {
        query_account_lock_verified(&tx, &account, &password_hash)
    });
    must_not_wait!("invite create / cell grant", |tx| {
        query_account_lock_live_many(&tx, &accounts)
    });
    must_not_wait!("password change", |tx| query_update_account_password(
        &tx,
        &account,
        &password_hash,
        &password_hash
    ));
    must_not_wait!("soft delete", |tx| query_account_soft_delete(
        &tx, &account, None
    ));

    // the purge's `FOR UPDATE` does wait
    let tx = client.transaction().await.unwrap();
    tx.execute("SET LOCAL lock_timeout = '200ms'", &[])
        .await
        .unwrap();
    let err = query_account_lock_for_purge(&tx, &account)
        .await
        .expect_err("the purge waits on the key-share lock");
    assert_eq!(err.code(), Some(&SqlState::LOCK_NOT_AVAILABLE), "{err}");
    drop(tx);
    holder.rollback().await.unwrap();
}
