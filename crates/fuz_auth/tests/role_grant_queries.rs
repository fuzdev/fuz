//! Integration tests for the `role_grant` writes and reads in
//! `actor_queries` against a live database: the idempotent grant over an
//! expired row and the global-only keeper resolution. Twin of `fuz_app`'s
//! `auth/role_grant_queries.db.test.ts`.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::time::{Duration, SystemTime};

use fuz_auth::actor_queries::{
    CreateRoleGrantInput, query_create_role_grant, query_keeper_account_id,
    query_role_grant_lock_active,
};
use fuz_auth::role::{ROLE_ADMIN, ROLE_KEEPER};
use fuz_testing::{seed_account_actor, seed_actor};

use crate::common;
use common::fresh_db;

/// The revoke columns of one `role_grant` row: `(revoked, revoked_by, revoked_reason)`.
async fn revoke_state(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    id: uuid::Uuid,
) -> (bool, Option<uuid::Uuid>, Option<String>) {
    let row = client
        .query_one(
            "SELECT revoked_at IS NOT NULL, revoked_by, revoked_reason FROM role_grant WHERE id = $1",
            &[&id],
        )
        .await
        .expect("read role_grant revoke state");
    (row.get(0), row.get(1), row.get(2))
}

/// An expired-but-unrevoked grant still holds the partial unique slot; a
/// re-grant revokes it and inserts a fresh active row instead of handing the
/// dead row back as the "existing" grant.
#[tokio::test]
async fn grant_over_expired_row_revokes_it_and_inserts_fresh() {
    let pool = fresh_db().await;
    let actor_id = seed_actor(&pool, "expired_regrant").await;
    let client = pool.get().await.expect("pool.get");
    let past = SystemTime::now() - Duration::from_secs(60);
    let expired = query_create_role_grant(
        &client,
        CreateRoleGrantInput {
            expires_at: Some(past),
            ..CreateRoleGrantInput::new(actor_id, ROLE_ADMIN, None)
        },
    )
    .await
    .expect("seed expired grant");
    let fresh = query_create_role_grant(
        &client,
        CreateRoleGrantInput::new(actor_id, ROLE_ADMIN, None),
    )
    .await
    .expect("re-grant");
    assert_ne!(
        fresh.id, expired.id,
        "re-grant over an expired row mints a fresh grant"
    );
    assert_eq!(revoke_state(&client, fresh.id).await, (false, None, None));
    assert_eq!(
        revoke_state(&client, expired.id).await,
        (true, None, Some("expired".to_owned())),
        "the expired row is revoked as 'expired' with no revoking actor",
    );
}

/// An unexpired grant with an expiry is still the active grant: the re-grant
/// returns the same row.
#[tokio::test]
async fn grant_over_unexpired_row_returns_same_row() {
    let pool = fresh_db().await;
    let actor_id = seed_actor(&pool, "unexpired_regrant").await;
    let client = pool.get().await.expect("pool.get");
    let future = SystemTime::now() + Duration::from_secs(3600);
    let first = query_create_role_grant(
        &client,
        CreateRoleGrantInput {
            expires_at: Some(future),
            ..CreateRoleGrantInput::new(actor_id, ROLE_ADMIN, None)
        },
    )
    .await
    .expect("seed unexpired grant");
    let second = query_create_role_grant(
        &client,
        CreateRoleGrantInput::new(actor_id, ROLE_ADMIN, None),
    )
    .await
    .expect("re-grant");
    assert_eq!(second.id, first.id, "idempotent over the active grant");
    assert_eq!(revoke_state(&client, first.id).await, (false, None, None));
}

/// Grant `teacher` globally (`scope_id: None`) or at a `class` scope.
async fn grant_teacher(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    actor_id: uuid::Uuid,
    scope_id: Option<&uuid::Uuid>,
    expires_at: Option<SystemTime>,
) -> fuz_auth::RoleGrantRow {
    query_create_role_grant(
        client,
        CreateRoleGrantInput {
            scope_kind: scope_id.map(|_| "class"),
            scope_id: scope_id.copied(),
            expires_at,
            ..CreateRoleGrantInput::new(actor_id, "teacher", None)
        },
    )
    .await
    .expect("grant teacher")
}

/// The expired-row revoke is scoped to the exact `(actor, role, scope)` slot.
/// Every seeded row is expired, so only the scope clauses can spare a
/// neighbor: a scoped re-grant leaves the global grant and another scope
/// alone, and a global re-grant leaves the scoped rows alone.
#[tokio::test]
async fn expired_row_revoke_touches_only_its_own_slot() {
    let pool = fresh_db().await;
    let actor_id = seed_actor(&pool, "expired_scoped_regrant").await;
    let client = pool.get().await.expect("pool.get");
    let scope_a = uuid::Uuid::new_v4();
    let scope_b = uuid::Uuid::new_v4();
    let past = SystemTime::now() - Duration::from_secs(60);
    let global = grant_teacher(&client, actor_id, None, Some(past)).await;
    let expired_a = grant_teacher(&client, actor_id, Some(&scope_a), Some(past)).await;
    let expired_b = grant_teacher(&client, actor_id, Some(&scope_b), Some(past)).await;

    let fresh_a = grant_teacher(&client, actor_id, Some(&scope_a), None).await;
    assert_ne!(fresh_a.id, expired_a.id);
    assert!(revoke_state(&client, expired_a.id).await.0);
    assert!(
        !revoke_state(&client, global.id).await.0,
        "a scoped re-grant spares the global grant",
    );
    assert!(
        !revoke_state(&client, expired_b.id).await.0,
        "a scoped re-grant spares another scope",
    );

    let fresh_global = grant_teacher(&client, actor_id, None, None).await;
    assert_ne!(fresh_global.id, global.id);
    assert!(revoke_state(&client, global.id).await.0);
    assert!(
        !revoke_state(&client, expired_b.id).await.0,
        "a global re-grant spares a scoped row",
    );
}

/// Keeper resolution reads the global grant only: a scoped keeper row (which no
/// grant verb writes, but direct SQL or a consumer can) must not resolve the
/// daemon-token identity.
#[tokio::test]
async fn scoped_keeper_grant_does_not_resolve_keeper() {
    let pool = fresh_db().await;
    let scoped_actor = seed_actor(&pool, "scoped_keeper").await;
    let client = pool.get().await.expect("pool.get");
    let scope_id = uuid::Uuid::new_v4();
    query_create_role_grant(
        &client,
        CreateRoleGrantInput {
            scope_kind: Some("class"),
            scope_id: Some(scope_id),
            ..CreateRoleGrantInput::new(scoped_actor, ROLE_KEEPER, None)
        },
    )
    .await
    .expect("seed scoped keeper grant");
    assert_eq!(
        query_keeper_account_id(&client)
            .await
            .expect("resolve keeper"),
        None,
        "a scoped keeper grant must not resolve the keeper account",
    );

    // Control: the global keeper resolves even with the scoped row present.
    let (keeper_account, keeper_actor) = seed_account_actor(&pool, "global_keeper").await;
    query_create_role_grant(
        &client,
        CreateRoleGrantInput::new(keeper_actor, ROLE_KEEPER, None),
    )
    .await
    .expect("seed global keeper grant");
    assert_eq!(
        query_keeper_account_id(&client)
            .await
            .expect("resolve keeper"),
        Some(keeper_account),
    );
}

/// The pre-commit reconfirm keeps an active grant and one the acting actor
/// revoked in this transaction (`revoked_by` it, `revoked_at = NOW()`), and
/// drops one revoked by another actor in this same transaction — so
/// `revoked_at` alone can't stand it — and one the actor revoked before this
/// transaction began, so `revoked_by` alone can't. Twin of the TS
/// `auth/role_snapshot_reconfirm.db.test.ts` case.
#[tokio::test]
async fn the_lock_stands_active_grants_and_the_actors_own_revoke_in_this_transaction() {
    let pool = fresh_db().await;
    let actor = seed_actor(&pool, "snapshot_self").await;
    let other = seed_actor(&pool, "snapshot_other").await;
    let mut client = pool.get().await.expect("pool.get");
    let mut grants = Vec::new();
    for role in [
        "snapshot_active",
        "snapshot_own_now",
        "snapshot_other_now",
        "snapshot_own_before",
    ] {
        grants.push(fuz_testing::grant_role(&pool, actor, role).await);
    }
    let mut grants = grants.into_iter();
    let mut next = || grants.next().expect("a seeded grant");
    let (active, own_now, other_now, own_before) = (next(), next(), next(), next());
    client
        .execute(
            "UPDATE role_grant SET revoked_at = '2000-01-01T00:00:00Z', revoked_by = $2 WHERE id = $1",
            &[&own_before, &actor],
        )
        .await
        .expect("revoke before");
    let tx = client.transaction().await.expect("begin");
    for (id, by) in [(own_now, actor), (other_now, other)] {
        tx.execute(
            "UPDATE role_grant SET revoked_at = NOW(), revoked_by = $2 WHERE id = $1",
            &[&id, &by],
        )
        .await
        .expect("revoke now");
    }
    let mut standing =
        query_role_grant_lock_active(&tx, &[active, own_now, other_now, own_before], &actor)
            .await
            .expect("lock");
    tx.rollback().await.expect("rollback");
    standing.sort_unstable();
    let mut expected = vec![active, own_now];
    expected.sort_unstable();
    assert_eq!(standing, expected);
}
