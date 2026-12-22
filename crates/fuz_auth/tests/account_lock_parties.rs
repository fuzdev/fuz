//! `query_account_lock_live_parties` — the lock every party-ordered spine
//! write takes (offer, invite, assign, cell grant) — against a live database.
//!
//! What it reports: the union of the named accounts and the named actors'
//! accounts that are live (each once, however often named), every named
//! actor's binding to its account whether live or not, and an actor as live
//! only when it and its account both are; a live account's live actors oldest
//! first. Both inputs empty runs no statement.
//!
//! And how it locks, on two connections (PostgreSQL only — the waits are read
//! off `pg_stat_activity`): it waits on an uncommitted delete of an actor's
//! account and then reports the actor not live; a delete waits on its held
//! lock; and it takes its rows in id order whichever way each is named.
//!
//! Twin of the `query_account_lock_live_parties` cases in `fuz_app`'s
//! `src/test/auth/account_queries.lock_live_parties.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use fuz_auth::account_queries::{LockedParties, query_account_lock_live_parties};
use fuz_db::Pool;
use fuz_testing::{
    backend_pid, in_tx, race, seed_account_actor, seed_extra_actor, until_blocked_by,
};
use uuid::Uuid;

use crate::common;
use common::{fresh_db, fresh_postgres_db};

/// The helper on a committed transaction of its own.
async fn lock(pool: &Pool, account_ids: &[Uuid], actor_ids: &[Uuid]) -> LockedParties {
    in_tx!(pool, |tx| query_account_lock_live_parties(
        &tx,
        account_ids,
        actor_ids
    ))
    .expect("query_account_lock_live_parties")
}

/// Soft-delete an account and its actors, as an account delete writes them
/// (the account row first).
async fn soft_delete(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    account_id: Uuid,
) -> Result<(), tokio_postgres::Error> {
    client
        .execute(
            "UPDATE account SET deleted_at = NOW() WHERE id = $1",
            &[&account_id],
        )
        .await?;
    client
        .execute(
            "UPDATE actor SET deleted_at = NOW() WHERE account_id = $1",
            &[&account_id],
        )
        .await?;
    Ok(())
}

async fn soft_delete_actor(pool: &Pool, actor_id: Uuid) {
    let client = pool.get().await.unwrap();
    client
        .execute(
            "UPDATE actor SET deleted_at = NOW() WHERE id = $1",
            &[&actor_id],
        )
        .await
        .unwrap();
}

async fn set_created_at(pool: &Pool, actor_id: Uuid, created_at: &str) {
    let client = pool.get().await.unwrap();
    client
        .execute(
            "UPDATE actor SET created_at = $2::text::timestamptz WHERE id = $1",
            &[&actor_id, &created_at],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn it_locks_the_live_union_of_named_accounts_and_actors_accounts() {
    let pool = fresh_db().await;
    let (a, a_actor) = seed_account_actor(&pool, "parties_a").await;
    let (b, b_actor) = seed_account_actor(&pool, "parties_b").await;
    let (c, _) = seed_account_actor(&pool, "parties_c").await;

    // Accounts only.
    let parties = lock(&pool, &[a, b], &[]).await;
    assert!(parties.account_is_live(&a) && parties.account_is_live(&b));
    assert!(
        !parties.account_is_live(&c),
        "an unnamed account isn't locked"
    );
    assert_eq!(parties.account_live_actor_ids(&a), vec![a_actor]);

    // Actors only.
    let parties = lock(&pool, &[], &[a_actor, b_actor]).await;
    assert!(parties.account_is_live(&a) && parties.account_is_live(&b));
    assert!(!parties.account_is_live(&c));
    assert!(parties.actor_is_live(&a_actor) && parties.actor_is_live(&b_actor));
    assert_eq!(parties.actor_account_id(&a_actor), Some(a));

    // Mixed, with an account named both directly and through its actor, and
    // ids named twice: each account once.
    let parties = lock(&pool, &[a, c, c], &[a_actor, b_actor, b_actor]).await;
    for account in [a, b, c] {
        assert!(parties.account_is_live(&account));
        assert_eq!(parties.account_live_actor_ids(&account).len(), 1);
    }
    assert!(parties.actor_is_live(&a_actor) && parties.actor_is_live(&b_actor));
}

#[tokio::test]
async fn it_reports_missing_tombstoned_and_dead_account_actors() {
    let pool = fresh_db().await;
    let (live_account, tombstoned_actor) = seed_account_actor(&pool, "parties_live").await;
    let other_actor = seed_extra_actor(&pool, live_account, "parties_live_2").await;
    soft_delete_actor(&pool, tombstoned_actor).await;
    let (dead_account, dead_actor) = seed_account_actor(&pool, "parties_dead").await;
    {
        let client = pool.get().await.unwrap();
        soft_delete(&client, dead_account).await.unwrap();
    }
    let missing = Uuid::new_v4();
    let missing_account = Uuid::new_v4();

    let parties = lock(
        &pool,
        &[missing_account],
        &[missing, tombstoned_actor, dead_actor],
    )
    .await;

    assert!(!parties.actor_is_live(&missing), "a missing actor");
    assert_eq!(parties.actor_account_id(&missing), None);
    assert!(
        !parties.account_is_live(&missing_account),
        "a missing account"
    );

    assert!(
        !parties.actor_is_live(&tombstoned_actor),
        "a tombstoned actor of a live account"
    );
    assert!(
        parties.account_is_live(&live_account),
        "its account is still locked"
    );
    assert_eq!(
        parties.actor_account_id(&tombstoned_actor),
        Some(live_account)
    );
    assert_eq!(
        parties.account_live_actor_ids(&live_account),
        vec![other_actor],
        "the live account's other actor is read too"
    );

    assert!(
        !parties.actor_is_live(&dead_actor),
        "an actor of a dead account"
    );
    assert!(
        !parties.account_is_live(&dead_account),
        "a tombstoned account isn't locked"
    );
    assert_eq!(parties.actor_account_id(&dead_actor), Some(dead_account));
    assert_eq!(
        parties.account_live_actor_ids(&dead_account),
        Vec::<Uuid>::new()
    );
}

#[tokio::test]
async fn a_live_accounts_live_actors_come_oldest_first() {
    let pool = fresh_db().await;
    let (account, first) = seed_account_actor(&pool, "parties_order").await;
    let second = seed_extra_actor(&pool, account, "parties_order_2").await;
    let third = seed_extra_actor(&pool, account, "parties_order_3").await;
    let gone = seed_extra_actor(&pool, account, "parties_order_4").await;
    set_created_at(&pool, third, "2020-01-01T00:00:00Z").await;
    set_created_at(&pool, first, "2020-01-02T00:00:00Z").await;
    set_created_at(&pool, gone, "2020-01-03T00:00:00Z").await;
    set_created_at(&pool, second, "2020-01-04T00:00:00Z").await;
    soft_delete_actor(&pool, gone).await;

    let parties = lock(&pool, &[account], &[]).await;
    assert_eq!(
        parties.account_live_actor_ids(&account),
        vec![third, first, second],
        "oldest first, the tombstoned one left out"
    );
}

#[tokio::test]
async fn both_inputs_empty_run_no_statement() {
    let pool = fresh_db().await;
    let mut client = pool.get().await.unwrap();
    let tx = client.transaction().await.unwrap();
    // An aborted transaction refuses every statement, so a call that runs one
    // errors.
    assert!(
        tx.execute("SELECT * FROM no_such_table", &[])
            .await
            .is_err()
    );
    assert!(
        tx.execute("SELECT 1", &[]).await.is_err(),
        "control: the transaction refuses statements"
    );
    let parties = query_account_lock_live_parties(&tx, &[], &[])
        .await
        .expect("no statement runs");
    assert!(!parties.account_is_live(&Uuid::new_v4()));
    tx.rollback().await.unwrap();
}

// -- the lock, on two connections ----------------------------------------------

#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn it_waits_on_an_uncommitted_delete_of_an_actors_account_and_then_sees_it() {
    let pool = fresh_postgres_db().await;
    let (account, actor) = seed_account_actor(&pool, "parties_waits").await;
    let (held, result, waited) = race!(
        &pool,
        first: |tx| soft_delete(&tx, account),
        second: in_tx!(pool, |lock_tx| query_account_lock_live_parties(&lock_tx, &[], &[actor]))
    );
    held.expect("soft delete");
    assert!(waited, "the lock waits on the tombstone's row lock");
    let parties = result.expect("the lock that waited");
    assert!(
        !parties.actor_is_live(&actor),
        "the actor is seen tombstoned"
    );
    assert!(
        !parties.account_is_live(&account),
        "the account isn't locked"
    );
    assert_eq!(parties.actor_account_id(&actor), Some(account));
}

#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_delete_waits_on_its_held_lock() {
    let pool = fresh_postgres_db().await;
    let (account, actor) = seed_account_actor(&pool, "parties_held").await;
    let (held, deleted, waited) = race!(
        &pool,
        first: |tx| query_account_lock_live_parties(&tx, &[], &[actor]),
        second: in_tx!(pool, |delete_tx| soft_delete(&delete_tx, account))
    );
    assert!(held.expect("the lock").actor_is_live(&actor));
    assert!(waited, "the delete waits on the share lock");
    deleted.expect("the delete commits after it");
}

/// The rows are taken in id order however each is named: with the higher id
/// held by another transaction, the lock waits on it already holding the
/// lower — named by account in one round and by actor in the other.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn it_takes_its_rows_in_id_order_however_they_are_named() {
    let pool = fresh_postgres_db().await;
    let (a, a_actor) = seed_account_actor(&pool, "parties_order_a").await;
    let (b, b_actor) = seed_account_actor(&pool, "parties_order_b").await;
    let ((lo, lo_actor), (hi, hi_actor)) = if a < b {
        ((a, a_actor), (b, b_actor))
    } else {
        ((b, b_actor), (a, a_actor))
    };

    for (account_ids, actor_ids) in [([hi], [lo_actor]), ([lo], [hi_actor])] {
        let mut holder_client = pool.get().await.unwrap();
        let holder = holder_client.transaction().await.unwrap();
        holder
            .query_one("SELECT id FROM account WHERE id = $1 FOR UPDATE", &[&hi])
            .await
            .unwrap();
        let holder_pid = backend_pid(&holder).await;

        let locked = async {
            in_tx!(pool, |lock_tx| query_account_lock_live_parties(
                &lock_tx,
                &account_ids,
                &actor_ids
            ))
        };
        let probe_then_release = async {
            until_blocked_by(&pool, holder_pid, "the lock waits on the held row").await;
            let probe = pool.get().await.unwrap();
            let lower = probe
                .query_opt(
                    "SELECT id FROM account WHERE id = $1 FOR UPDATE NOWAIT",
                    &[&lo],
                )
                .await;
            holder.commit().await.unwrap();
            lower
        };
        let (locked, lower) = tokio::join!(locked, probe_then_release);
        let error = lower.expect_err("the lower row is held while the higher is waited on");
        assert_eq!(
            error.code(),
            Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE),
            "{error}"
        );
        let parties = locked.expect("the lock");
        assert!(parties.account_is_live(&lo) && parties.account_is_live(&hi));
    }
}
