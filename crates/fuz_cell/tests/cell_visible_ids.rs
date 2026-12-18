//! PG-backed integration tests for `query_cell_visible_ids` — the strict
//! relation-read visibility filter, one query through the view rule's SQL
//! form (`can_view_cell_sql`).
//!
//! The `cell_get` bundle runs every far-end id through this filter so an
//! editor of a public parent can't enumerate private children by id, and a
//! public cell can't leak the existence of private linked cells (the relation
//! lists apply the same predicate in SQL — see `cell_access_sql.rs`, which
//! also holds this read to the one read over its matrix). This pins its own
//! shape: the soft-deleted / absent → not-viewable collapse, duplicates, and
//! the arms by caller and review marker, each expectation written out.
//!
//! `fuz_cell_actions`' verb-layer use of this filter (the `cell_get` bundle
//! drop) stays exercised by `fuz_app`'s cross-backend `cell_relations` suite
//! against `testing_spine_stub`. Mirrors the TS
//! `src/test/db/cell_queries.visible_ids.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

mod common;

use common::fresh_db;
use fuz_auth::{AccountRow, ActorRow, ROLE_ADMIN, RequestActorContext, RoleGrantRow};
use fuz_cell::cell_grant_queries::query_cell_grant_create;
use fuz_cell::cell_grant_schema::{CellGrantLevel, CellGrantPrincipalInput};
use fuz_cell::cell_queries::{query_cell_create, query_cell_delete, query_cell_visible_ids};
use fuz_cell::cell_schema::CellVisibility;
use fuz_db::Pool;
use fuz_testing::seed_account_actor;
use serde_json::json;
use uuid::Uuid;

/// Seed an `account` + `actor` and return a `RequestActorContext` for that
/// actor carrying `roles` as actor-scoped role grants. The context's
/// `actor.id` is the value cells stamp into `created_by` for ownership.
async fn seed_caller(pool: &Pool, username: &str, roles: &[&str]) -> RequestActorContext {
    let (account_id, actor_id) = seed_account_actor(pool, username).await;
    RequestActorContext {
        account: AccountRow {
            id: account_id,
            username: username.to_owned(),
        },
        actor: ActorRow {
            id: actor_id,
            account_id,
            name: username.to_owned(),
        },
        role_grants: roles
            .iter()
            .map(|r| RoleGrantRow {
                id: Uuid::nil(),
                actor_id,
                role: (*r).to_owned(),
                scope_id: None,
            })
            .collect(),
    }
}

/// Seed a cell with the given visibility + owner; returns its id.
async fn seed_cell(pool: &Pool, visibility: CellVisibility, owner: Option<Uuid>) -> Uuid {
    let client = pool.get().await.unwrap();
    query_cell_create(
        &client,
        &json!({}),
        Some("note"),
        Some(visibility),
        None,
        None,
        None,
        None,
        None,
        owner,
    )
    .await
    .expect("create cell")
    .id
}

#[tokio::test]
async fn public_target_is_visible_to_anonymous() {
    // A public cell admits via the public arm alone, no auth.
    let pool = fresh_db().await;
    let cell = seed_cell(&pool, CellVisibility::Public, None).await;
    let client = pool.get().await.unwrap();
    let visible = query_cell_visible_ids(&client, None, &[cell])
        .await
        .unwrap();
    assert!(visible.contains(&cell));
}

#[tokio::test]
async fn private_target_is_hidden_from_a_non_owner() {
    // A private cell owned by someone else, with no grant to the caller, is not
    // viewable — the core enumeration guard.
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let stranger = seed_caller(&pool, "stranger", &[]).await;
    let cell = seed_cell(&pool, CellVisibility::Private, Some(owner.actor.id)).await;
    let client = pool.get().await.unwrap();
    let visible = query_cell_visible_ids(&client, Some(&stranger), &[cell])
        .await
        .unwrap();
    assert!(!visible.contains(&cell));
}

#[tokio::test]
async fn private_target_is_visible_to_its_owner() {
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let cell = seed_cell(&pool, CellVisibility::Private, Some(owner.actor.id)).await;
    let client = pool.get().await.unwrap();
    let visible = query_cell_visible_ids(&client, Some(&owner), &[cell])
        .await
        .unwrap();
    assert!(visible.contains(&cell));
}

#[tokio::test]
async fn private_target_is_visible_to_admin_without_a_grant() {
    // A global admin views every cell — visible with neither ownership nor
    // a grant.
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let admin = seed_caller(&pool, "admin", &[ROLE_ADMIN]).await;
    let cell = seed_cell(&pool, CellVisibility::Private, Some(owner.actor.id)).await;
    let client = pool.get().await.unwrap();
    let visible = query_cell_visible_ids(&client, Some(&admin), &[cell])
        .await
        .unwrap();
    assert!(visible.contains(&cell));
}

#[tokio::test]
async fn viewer_grant_admits_the_grantee() {
    // A `viewer` grant to the caller's actor admits a private target — the
    // grant arm.
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let grantee = seed_caller(&pool, "grantee", &[]).await;
    let cell = seed_cell(&pool, CellVisibility::Private, Some(owner.actor.id)).await;
    {
        let client = pool.get().await.unwrap();
        query_cell_grant_create(
            &client,
            cell,
            CellGrantLevel::Viewer,
            &CellGrantPrincipalInput::Actor {
                actor_id: grantee.actor.id,
            },
            Some(owner.actor.id),
        )
        .await
        .expect("grant");
    }
    let client = pool.get().await.unwrap();
    let visible = query_cell_visible_ids(&client, Some(&grantee), &[cell])
        .await
        .unwrap();
    assert!(visible.contains(&cell));
}

#[tokio::test]
async fn soft_deleted_target_is_absent_even_for_the_owner() {
    // The bulk load only returns active cells, so a soft-deleted target is
    // not-viewable for anyone — including its owner.
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let cell = seed_cell(&pool, CellVisibility::Public, Some(owner.actor.id)).await;
    {
        let client = pool.get().await.unwrap();
        assert!(
            query_cell_delete(&client, cell, Some(owner.actor.id))
                .await
                .unwrap()
        );
    }
    let client = pool.get().await.unwrap();
    let visible = query_cell_visible_ids(&client, Some(&owner), &[cell])
        .await
        .unwrap();
    assert!(!visible.contains(&cell));
}

#[tokio::test]
async fn nonexistent_id_is_absent() {
    let pool = fresh_db().await;
    let client = pool.get().await.unwrap();
    let visible = query_cell_visible_ids(&client, None, &[Uuid::new_v4()])
        .await
        .unwrap();
    assert!(visible.is_empty());
}

#[tokio::test]
async fn mixed_set_returns_only_the_viewable_subset_and_dedups() {
    // A mixed id-set (with a duplicate) returns exactly the viewable ids:
    // anonymous sees the public cell (once), not the private one.
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let public = seed_cell(&pool, CellVisibility::Public, None).await;
    let private = seed_cell(&pool, CellVisibility::Private, Some(owner.actor.id)).await;
    let client = pool.get().await.unwrap();
    // `public` listed twice to exercise the dedup.
    let visible = query_cell_visible_ids(&client, None, &[public, private, public])
        .await
        .unwrap();
    assert!(visible.contains(&public));
    assert!(!visible.contains(&private));
    assert_eq!(visible.len(), 1);
}

#[tokio::test]
async fn review_gates_the_public_and_grant_arms() {
    // A pending public target and a rejected granted one admit only their
    // owner — the filter runs the view rule, review admission included.
    let pool = fresh_db().await;
    let owner = seed_caller(&pool, "owner", &[]).await;
    let grantee = seed_caller(&pool, "grantee", &[]).await;
    let seed_reviewed = async |visibility, review_state| {
        let client = pool.get().await.unwrap();
        query_cell_create(
            &client,
            &json!({}),
            Some("note"),
            Some(visibility),
            None,
            None,
            None,
            Some(review_state),
            None,
            Some(owner.actor.id),
        )
        .await
        .expect("create reviewed cell")
        .id
    };
    let pending_public = seed_reviewed(CellVisibility::Public, "pending").await;
    let rejected_granted = seed_reviewed(CellVisibility::Private, "rejected").await;
    {
        let client = pool.get().await.unwrap();
        query_cell_grant_create(
            &client,
            rejected_granted,
            CellGrantLevel::Viewer,
            &CellGrantPrincipalInput::Actor {
                actor_id: grantee.actor.id,
            },
            Some(owner.actor.id),
        )
        .await
        .expect("grant");
    }
    let ids = [pending_public, rejected_granted];
    let client = pool.get().await.unwrap();
    let anon = query_cell_visible_ids(&client, None, &ids).await.unwrap();
    assert!(anon.is_empty(), "anon sees neither");
    let granted = query_cell_visible_ids(&client, Some(&grantee), &ids)
        .await
        .unwrap();
    assert!(
        granted.is_empty(),
        "the grant admits nothing while rejected"
    );
    let own = query_cell_visible_ids(&client, Some(&owner), &ids)
        .await
        .unwrap();
    assert_eq!(own.len(), 2, "the owner sees both");
}
