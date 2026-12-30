//! The removals of an admin beside each other, and beside another admin's
//! mutation, against a live database.
//!
//! Two removals of the last two admins, each a revoke, a delete or a purge,
//! never both commit: the second waits on the first, then is refused as the last
//! admin's. Every pairing runs with the first removal's account sorting below the
//! second's and above it, since the guard locks in id order.
//!
//! And an admin's mutation of what another admin holds commits beside that
//! admin's delete. It holds the other's account or rows of theirs, and locks its
//! caller's grants at its commit. The last-admin guard locks account rows alone,
//! so while it waits on the mutation it holds nothing the mutation goes on to
//! lock. The caller's account sorts below the other's, so the waiting guard has
//! passed it. The cell grant's case is in `fuz_cell_actions`' `tests/cell_authz.rs`.
//!
//! PostgreSQL only: each case observes a lock wait. The guard's own lock is pinned
//! in `account_delete.rs`. Twin of `fuz_app`'s
//! `src/test/auth/admin_removal.races.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use fuz_auth::admin_action_specs::ERROR_CANNOT_DELETE_LAST_ADMIN;
use fuz_auth::request_context::RequestActorContext;
use fuz_auth::role::{GrantPath, ROLE_ADMIN, RoleSpec};
use fuz_auth::role_grant_offer_action_specs::ERROR_CANNOT_REVOKE_LAST_ADMIN;
use fuz_auth::{
    AdminOfferAuthorize, RoleGrantOfferActionSpecs, RoleRegistry, confirm_actor_role_grants_active,
};
use fuz_db::{ActionDb, Pool};
use fuz_http::JsonrpcError;
use fuz_testing::{execute_sql, handler_context, in_tx, query_scalar, race, until_lock_waiters};
use serde_json::{Value, json};

use crate::common;
use common::{
    admin_dispatch, build_audit, fresh_postgres_db, reason, remove, seed_admin, seed_admin_actor,
    seed_role_grant_direct, with_admin,
};

/// An admin-grantable role the mutations revoke and offer.
const RACE_ROLE: &str = "race_role";

fn registry() -> RoleRegistry {
    RoleRegistry::new(vec![RoleSpec::new(RACE_ROLE, vec![GrantPath::Admin])]).unwrap()
}

/// A role-grant-offer verb by `auth`, on `tx`, with [`registry`].
async fn offer_verb(
    pool: &Pool,
    auth: &RequestActorContext,
    method: &str,
    params: &Value,
    tx: &deadpool_postgres::Transaction<'_>,
) -> Result<Value, JsonrpcError> {
    let audit = build_audit(pool.clone());
    let ctx = handler_context(auth, &audit);
    RoleGrantOfferActionSpecs::dispatch(
        method,
        params,
        &ctx,
        &ActionDb::Tx(tx),
        &AdminOfferAuthorize,
        &registry(),
    )
    .await
}

/// Two admins, the one with the lower account id first.
async fn seed_two_admins(pool: &Pool) -> [RequestActorContext; 2] {
    let mut admins = [
        seed_admin_actor(pool, "race_admin_one").await,
        seed_admin_actor(pool, "race_admin_two").await,
    ];
    admins.sort_by_key(|admin| admin.account.id);
    admins
}

/// A way to lose an admin.
#[derive(Debug, Clone, Copy)]
enum Removal {
    Delete,
    Revoke,
    Purge,
}

impl Removal {
    const ALL: [Self; 3] = [Self::Delete, Self::Revoke, Self::Purge];

    /// The reason the last admin's removal is refused with.
    const fn refusal(self) -> &'static str {
        match self {
            Self::Delete | Self::Purge => ERROR_CANNOT_DELETE_LAST_ADMIN,
            Self::Revoke => ERROR_CANNOT_REVOKE_LAST_ADMIN,
        }
    }

    /// Remove `admin` as `remover`, on `tx`.
    async fn run(
        self,
        pool: &Pool,
        remover: &RequestActorContext,
        admin: &RequestActorContext,
        tx: &deadpool_postgres::Transaction<'_>,
    ) -> Result<Value, JsonrpcError> {
        match self {
            Self::Delete => remove(pool, remover, "account_delete", admin.account.id, tx).await,
            Self::Purge => remove(pool, remover, "account_purge", admin.account.id, tx).await,
            Self::Revoke => {
                let grant: uuid::Uuid = query_scalar(
                    pool,
                    "SELECT id FROM role_grant WHERE actor_id = $1 AND role = $2",
                    &[&admin.actor.id, &ROLE_ADMIN],
                )
                .await;
                let params = json!({ "actor_id": admin.actor.id, "role_grant_id": grant });
                offer_verb(pool, remover, "role_grant_revoke", &params, tx).await
            }
        }
    }
}

#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn the_second_of_two_removals_of_the_last_two_admins_is_refused() {
    for first in Removal::ALL {
        for second in Removal::ALL {
            for first_is_lower in [true, false] {
                let label = format!("{first:?} then {second:?}, first lower: {first_is_lower}");
                let pool = fresh_postgres_db().await;
                // an admin in hand only, so the two are the last in the database
                let remover = with_admin(seed_admin(&pool).await);
                let [lower, higher] = seed_two_admins(&pool).await;
                let (a, b) = if first_is_lower {
                    (&lower, &higher)
                } else {
                    (&higher, &lower)
                };
                let (one, two, waited) = race!(
                    &pool,
                    first: |tx| first.run(&pool, &remover, a, &tx),
                    second: in_tx!(pool, |tx| second.run(&pool, &remover, b, &tx))
                );
                assert!(waited, "{label}: the second waits on the first");
                common::assert_ok(&one, &label);
                assert_eq!(
                    reason(&two.expect_err(&label)),
                    second.refusal(),
                    "{label}: the second is refused"
                );
                let admins: i64 = query_scalar(
                    &pool,
                    "SELECT COUNT(DISTINCT a.id) FROM account a
                     JOIN actor act ON act.account_id = a.id
                     JOIN role_grant rg ON rg.actor_id = act.id
                     WHERE rg.role = $1 AND rg.scope_id IS NULL AND rg.revoked_at IS NULL
                       AND a.deleted_at IS NULL AND act.deleted_at IS NULL",
                    &[&ROLE_ADMIN],
                )
                .await;
                assert_eq!(admins, 1, "{label}: one admin is left");
            }
        }
    }
}

/// What the caller runs against what the other admin holds.
#[derive(Debug, Clone, Copy)]
enum Mutation {
    SessionRevokeAll,
    TokenRevokeAll,
    AppRoleRevoke,
    OfferRetract,
    OfferDecline,
}

impl Mutation {
    const ALL: [Self; 5] = [
        Self::SessionRevokeAll,
        Self::TokenRevokeAll,
        Self::AppRoleRevoke,
        Self::OfferRetract,
        Self::OfferDecline,
    ];

    /// Seed what `caller` acts on, and return its method and params.
    async fn seed(
        self,
        pool: &Pool,
        caller: &RequestActorContext,
        other: &RequestActorContext,
    ) -> (&'static str, Value) {
        let of_other = json!({ "account_id": other.account.id });
        match self {
            Self::SessionRevokeAll => {
                execute_sql(
                    pool,
                    "INSERT INTO auth_session (id, account_id, expires_at)
                     VALUES ('race_session', $1, NOW() + INTERVAL '1 day')",
                    &[&other.account.id],
                )
                .await;
                ("admin_session_revoke_all", of_other)
            }
            Self::TokenRevokeAll => {
                execute_sql(
                    pool,
                    r#"INSERT INTO api_token (id, account_id, name, token_hash, scope)
                       VALUES ('tok_race', $1, 'race', repeat('a', 64),
                               '{"version":1,"kind":"full"}'::jsonb)"#,
                    &[&other.account.id],
                )
                .await;
                ("admin_token_revoke_all", of_other)
            }
            Self::AppRoleRevoke => {
                let grant = seed_role_grant_direct(pool, other.actor.id, RACE_ROLE, None).await;
                (
                    "role_grant_revoke",
                    json!({ "actor_id": other.actor.id, "role_grant_id": grant }),
                )
            }
            Self::OfferRetract => {
                let offer = offered(pool, caller, other).await;
                ("role_grant_offer_retract", json!({ "offer_id": offer }))
            }
            Self::OfferDecline => {
                let offer = offered(pool, other, caller).await;
                ("role_grant_offer_decline", json!({ "offer_id": offer }))
            }
        }
    }

    /// Run `method` as `caller` on `tx`, then lock its grants as the dispatcher
    /// does before the commit.
    async fn run(
        self,
        pool: &Pool,
        caller: &RequestActorContext,
        (method, params): &(&'static str, Value),
        tx: &deadpool_postgres::Transaction<'_>,
    ) -> Result<Value, JsonrpcError> {
        let result = match self {
            Self::SessionRevokeAll | Self::TokenRevokeAll => {
                let audit = build_audit(pool.clone());
                let ctx = handler_context(caller, &audit);
                admin_dispatch(method, params, &ctx, tx).await?
            }
            Self::AppRoleRevoke | Self::OfferRetract | Self::OfferDecline => {
                offer_verb(pool, caller, method, params, tx).await?
            }
        };
        confirm_actor_role_grants_active(tx, caller)
            .await
            .expect("the caller's grants stand");
        Ok(result)
    }
}

/// Offer [`RACE_ROLE`] from one admin to another, and return the offer's id.
async fn offered(pool: &Pool, from: &RequestActorContext, to: &RequestActorContext) -> Value {
    let params = json!({ "to_account_id": to.account.id, "role": RACE_ROLE });
    in_tx!(pool, |tx| offer_verb(
        pool,
        from,
        "role_grant_offer_create",
        &params,
        &tx
    ))
    .expect("the offer")["offer"]["id"]
        .clone()
}

#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn an_admins_mutation_and_another_admins_delete_both_commit() {
    let mut refused = Vec::new();
    for mutation in Mutation::ALL {
        let pool = fresh_postgres_db().await;
        let remover = seed_admin_actor(&pool, "race_remover").await;
        let [caller, other] = seed_two_admins(&pool).await;
        let call = mutation.seed(&pool, &caller, &other).await;

        // Holding the audit table stops the mutation at its audit row, past its
        // own locks and before its commit, where it locks its caller's grants.
        let mut holder_client = pool.get().await.unwrap();
        let holder = holder_client.transaction().await.unwrap();
        holder
            .execute("LOCK TABLE audit_log IN SHARE ROW EXCLUSIVE MODE", &[])
            .await
            .expect("hold the audit table");

        let mutates = async { in_tx!(pool, |tx| mutation.run(&pool, &caller, &call, &tx)) };
        let deletes = async {
            until_lock_waiters(&pool, 1, "the mutation waits at its audit row").await;
            in_tx!(pool, |tx| remove(
                &pool,
                &remover,
                "account_delete",
                other.account.id,
                &tx
            ))
        };
        let releases = async {
            until_lock_waiters(&pool, 2, "the delete waits").await;
            holder.commit().await.expect("release");
        };
        let (mutated, deleted, ()) = tokio::join!(mutates, deletes, releases);
        if mutated.is_err() || deleted.is_err() {
            refused.push(format!(
                "{mutation:?}: {mutated:?}, and the delete: {deleted:?}"
            ));
        }
    }
    assert!(refused.is_empty(), "both commit: {refused:#?}");
}
