//! `actor_search` admission-gate and reach integration tests.
//!
//! The unbounded-search branch (`scope_ids` absent) is admin-only, and its
//! admin check is account-grain: the account-grain posture never resolves an actor, so the gate reads the grant off the *account* rather
//! than off a resolved actor the way an actor-grain spec would. That makes it
//! the one place a tombstoned actor's surviving `role_grant` could admit —
//! soft-delete is reversible and deliberately does not revoke grants — so the
//! handler reads the tombstone-aware `query_account_has_active_global_role`.
//!
//! There is no wire-level probe for this: the isolating state is a live
//! credential whose granting actor is tombstoned, and the account-grain
//! search has no `acting` slot to name an actor with. The gate is therefore
//! pinned here, against the DB, with the live-actor case as the control —
//! swap the query back to the tombstone-blind sibling and the tombstoned case
//! finds everyone where it expects no one.
//!
//! The non-admin reach over populated scopes follows, and the tombstone
//! exclusion both resolvers share.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use crate::common;

use std::sync::Arc;

use fuz_auth::actor_queries::query_actor_soft_delete;
use fuz_auth::actor_search_queries::{ActorSearchReach, query_actor_search};
use fuz_auth::{
    AccountActionContext, AccountRow, ActorSearchActionSpecs, AuditEmitter, ConnectionCloser,
    NoopAuditPostCommit, ROLE_ADMIN, RequestContext,
};
use serde_json::{Value, json};

/// Build the account-grain context `actor_search` dispatches under.
fn account_ctx<'a>(
    auth: &'a RequestContext,
    audit: &'a Arc<AuditEmitter>,
    closer: &'a Arc<dyn ConnectionCloser>,
) -> AccountActionContext<'a> {
    AccountActionContext {
        auth,
        credential_type: None,
        session_hash: None,
        audit,
        post_commit: &NoopAuditPostCommit,
        connection_closer: closer,
        notification_sender: common::noop_notification_sender(),
        client_ip: Some("127.0.0.1".to_owned()),
    }
}

/// Seed an account with one actor holding a global `admin` grant, and return
/// the caller's context alongside that actor's id.
async fn seed_admin_account(pool: &fuz_db::Pool, username: &str) -> (RequestContext, uuid::Uuid) {
    let (account_id, actor_id) = fuz_testing::seed_account_actor(pool, username).await;
    common::seed_role_grant_direct(pool, actor_id, ROLE_ADMIN, None).await;
    (
        RequestContext {
            account: AccountRow {
                id: account_id,
                username: username.to_owned(),
            },
        },
        actor_id,
    )
}

async fn search(
    pool: &fuz_db::Pool,
    auth: &RequestContext,
    params: &Value,
) -> Result<Value, fuz_http::JsonrpcError> {
    let audit = common::build_audit(pool.clone());
    let closer = common::closer();
    let ctx = account_ctx(auth, &audit, &closer);
    let client = pool.get().await.expect("pool.get");
    ActorSearchActionSpecs::dispatch("actor_search", params, &ctx, &client).await
}

#[tokio::test]
async fn unbounded_search_admits_an_admin_and_not_a_tombstoned_one() {
    let pool = common::fresh_db().await;
    let (auth, actor_id) = seed_admin_account(&pool, "search_admin").await;
    fuz_testing::seed_account_actor(&pool, "search_target").await;
    let params = json!({"query": "search"});

    // Control: the grant is live, so the unbounded arm runs and finds rows.
    let admitted = search(&pool, &auth, &params).await.expect("admin admitted");
    let actors = admitted["actors"].as_array().expect("actors array");
    assert!(
        !actors.is_empty(),
        "the live-actor control must reach the search: {admitted}"
    );

    // Tombstone the granting actor. The `role_grant` row survives — that is
    // what makes the blind query fail open here.
    let client = pool.get().await.expect("pool.get");
    assert!(
        query_actor_soft_delete(&client, &actor_id, None)
            .await
            .expect("soft delete"),
        "an active actor row must have flipped"
    );
    drop(client);

    let found = search(&pool, &auth, &params).await.expect("search");
    assert!(
        result_ids(&found).is_empty(),
        "a tombstoned admin grant must not admit the unbounded arm: {found}"
    );
}

/// A caller account and its actor, with no grant yet.
async fn seed_caller(pool: &fuz_db::Pool, username: &str) -> (RequestContext, uuid::Uuid) {
    let (account_id, actor_id) = fuz_testing::seed_account_actor(pool, username).await;
    (
        RequestContext {
            account: AccountRow {
                id: account_id,
                username: username.to_owned(),
            },
        },
        actor_id,
    )
}

async fn seed_member(pool: &fuz_db::Pool, username: &str, scope: uuid::Uuid) -> uuid::Uuid {
    let (_, actor_id) = fuz_testing::seed_account_actor(pool, username).await;
    seed_scoped_grant(pool, actor_id, scope).await;
    actor_id
}

async fn seed_scoped_grant(pool: &fuz_db::Pool, actor_id: uuid::Uuid, scope: uuid::Uuid) {
    let client = pool.get().await.expect("pool.get");
    client
        .execute(
            "INSERT INTO role_grant (actor_id, role, scope_kind, scope_id)
             VALUES ($1, 'classroom_student', 'classroom', $2)",
            &[&actor_id, &scope],
        )
        .await
        .expect("scoped grant");
}

async fn run_sql(pool: &fuz_db::Pool, sql: &str, id: uuid::Uuid) {
    let client = pool.get().await.expect("pool.get");
    let changed = client.execute(sql, &[&id]).await.expect("setup sql");
    assert_eq!(changed, 1, "the setup statement must hit its row: {sql}");
}

fn result_ids(result: &Value) -> Vec<String> {
    result["actors"]
        .as_array()
        .expect("actors array")
        .iter()
        .map(|a| a["id"].as_str().expect("id").to_owned())
        .collect()
}

/// The non-admin reach, over *populated* scopes: an empty foreign one answers
/// `[]` with or without the authority check.
#[tokio::test]
async fn a_non_admin_reaches_only_scopes_its_account_holds() {
    let pool = common::fresh_db().await;
    let (auth, caller) = seed_caller(&pool, "reach_caller").await;
    let (held, foreign) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let in_held = seed_member(&pool, "member_held", held).await;
    let in_foreign = seed_member(&pool, "member_foreign", foreign).await;
    let params = |scopes: &[uuid::Uuid]| json!({"query": "member_", "scope_ids": scopes});
    let reach = async |scopes: &[uuid::Uuid]| {
        result_ids(&search(&pool, &auth, &params(scopes)).await.expect("search"))
    };

    // Nothing held: neither populated scope answers, and the empty
    // intersection is not the unbounded arm.
    assert!(reach(&[held, foreign]).await.is_empty());

    // Any active grant lends reach, over its own scope alone.
    seed_scoped_grant(&pool, caller, held).await;
    assert_eq!(reach(&[held]).await, [in_held.to_string()]);
    assert!(reach(&[foreign]).await.is_empty());
    assert_eq!(reach(&[foreign, held]).await, [in_held.to_string()]);

    // Naming none is every held scope; naming an empty list is none.
    let all_held = search(&pool, &auth, &json!({"query": "member_"}))
        .await
        .expect("search");
    assert_eq!(result_ids(&all_held), [in_held.to_string()]);
    assert!(reach(&[]).await.is_empty());

    // A revoked one doesn't.
    run_sql(
        &pool,
        "UPDATE role_grant SET revoked_at = NOW() WHERE actor_id = $1",
        caller,
    )
    .await;
    assert!(reach(&[held]).await.is_empty());

    // Control: an admin reaches a populated scope it holds nothing on.
    let (admin, _) = seed_admin_account(&pool, "reach_admin").await;
    let found = search(&pool, &admin, &params(&[foreign]))
        .await
        .expect("admin search");
    assert_eq!(result_ids(&found), [in_foreign.to_string()]);
    let none = search(&pool, &admin, &params(&[])).await.expect("search");
    assert!(
        result_ids(&none).is_empty(),
        "an empty list is no one: {none}"
    );
}

/// Each way a held grant stops lending reach, beside the live control.
#[tokio::test]
async fn a_dead_grant_lends_no_reach() {
    let pool = common::fresh_db().await;
    let scope = uuid::Uuid::new_v4();
    let member = seed_member(&pool, "target_member", scope).await;
    let forms = [
        json!({"query": "target_", "scope_ids": [scope]}),
        json!({"query": "target_"}),
    ];
    for (name, kill) in [
        ("live", None),
        (
            "expired",
            Some("UPDATE role_grant SET expires_at = NOW() - INTERVAL '1 day' WHERE actor_id = $1"),
        ),
        (
            "revoked",
            Some("UPDATE role_grant SET revoked_at = NOW() WHERE actor_id = $1"),
        ),
        (
            "tombstoned",
            Some("UPDATE actor SET deleted_at = NOW() WHERE id = $1"),
        ),
        (
            "account_gone",
            Some(
                "UPDATE account SET deleted_at = NOW()
                 WHERE id = (SELECT account_id FROM actor WHERE id = $1)",
            ),
        ),
    ] {
        let (auth, caller) = seed_caller(&pool, &format!("dead_{name}")).await;
        seed_scoped_grant(&pool, caller, scope).await;
        if let Some(sql) = kill {
            run_sql(&pool, sql, caller).await;
        }
        let expected: Vec<String> = if kill.is_none() {
            vec![member.to_string()]
        } else {
            Vec::new()
        };
        for params in &forms {
            let ids = result_ids(&search(&pool, &auth, params).await.expect("search"));
            assert_eq!(ids, expected, "{name}: {params}");
        }
    }
}

/// The reach is the account's: a grant on any of its actors counts, and a
/// global grant (no scope) is not a grant on every scope.
#[tokio::test]
async fn reach_is_account_grain_and_a_global_grant_is_no_scope() {
    let pool = common::fresh_db().await;
    let scope = uuid::Uuid::new_v4();
    let member = seed_member(&pool, "grain_member", scope).await;
    let params = json!({"query": "grain_", "scope_ids": [scope]});

    let (auth, caller) = seed_caller(&pool, "caller_grain").await;
    // on the searched side too, where a NULL scope could match a NULL
    for actor_id in [caller, member] {
        common::seed_role_grant_direct(&pool, actor_id, "classroom_student", None).await;
    }
    for params in [&params, &json!({"query": "grain_"})] {
        let ids = result_ids(&search(&pool, &auth, params).await.expect("search"));
        assert!(
            ids.is_empty(),
            "a global non-admin grant, {params}: {ids:?}"
        );
    }

    let client = pool.get().await.expect("pool.get");
    let second: uuid::Uuid = client
        .query_one(
            "INSERT INTO actor (account_id, name) VALUES ($1, 'second') RETURNING id",
            &[&auth.account.id],
        )
        .await
        .expect("second actor")
        .get(0);
    drop(client);
    seed_scoped_grant(&pool, second, scope).await;
    let ids = result_ids(&search(&pool, &auth, &params).await.expect("search"));
    assert_eq!(ids, [member.to_string()]);
}

/// Neither resolver returns a tombstone: `query_actor_search` (admin-global
/// and scoped paths) and `query_actors_by_ids` drop a soft-deleted actor and
/// every actor of a soft-deleted account, beside a live control.
#[tokio::test]
async fn search_and_lookup_exclude_soft_deleted_actors_and_accounts() {
    let pool = common::fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let scope = uuid::Uuid::new_v4();
    let mut actors = Vec::new();
    for username in ["tomb_live", "tomb_actor_gone", "tomb_account_gone"] {
        let (account_id, actor_id) = fuz_testing::seed_account_actor(&pool, username).await;
        client
            .execute(
                "INSERT INTO role_grant (actor_id, role, scope_kind, scope_id)
                 VALUES ($1, 'classroom_student', 'classroom', $2)",
                &[&actor_id, &scope],
            )
            .await
            .expect("scoped grant");
        actors.push((account_id, actor_id));
    }
    let [(_, live), (_, actor_gone), (account_gone, of_gone_account)] = actors[..] else {
        unreachable!()
    };
    assert!(
        query_actor_soft_delete(&client, &actor_gone, None)
            .await
            .expect("actor soft delete")
    );
    assert!(
        fuz_auth::account_queries::query_account_soft_delete(&client, &account_gone, None)
            .await
            .expect("account soft delete")
            .is_some()
    );

    let scopes = [scope];
    // a live holder, so the held-scope reach isn't empty for want of one
    let (account_id, holder) = fuz_testing::seed_account_actor(&pool, "other_holder").await;
    seed_scoped_grant(&pool, holder, scope).await;
    for reach in [
        ActorSearchReach::All,
        ActorSearchReach::Scopes(&scopes),
        ActorSearchReach::HeldScopes {
            account_id,
            scope_ids: Some(&scopes),
        },
        ActorSearchReach::HeldScopes {
            account_id,
            scope_ids: None,
        },
    ] {
        let rows = query_actor_search(&client, "tomb_", reach, 10)
            .await
            .expect("search");
        let ids: Vec<uuid::Uuid> = rows.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![live], "{reach:?}");
    }
    let rows =
        fuz_auth::actor_queries::query_actors_by_ids(&client, &[live, actor_gone, of_gone_account])
            .await
            .expect("lookup");
    let ids: Vec<uuid::Uuid> = rows.iter().map(|r| r.id).collect();
    assert_eq!(ids, vec![live]);
}
