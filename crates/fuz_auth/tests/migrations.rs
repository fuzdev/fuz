//! Integration test: `fuz_auth` migration registers cleanly against a
//! live database.

use fuz_auth::AUTH_MIGRATIONS;
use fuz_db::{MigrationNamespace, run_migrations};
use fuz_testing::{TestEngine, TestingDbOptions, execute_sql, query_scalar};

/// This suite's database: an **empty** migration list — the tests below drive
/// `run_migrations` themselves and assert on what it applies, so the fixture
/// must hand back a bare database.
const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_auth",
    migrations: &[],
    setup_sql: None,
    engine: TestEngine::Any,
};

#[tokio::test]
async fn migrations_run_once() {
    let pool = DB.open().await;

    let results = run_migrations(&pool, &[AUTH_MIGRATIONS])
        .await
        .expect("first migration run");
    assert_eq!(results.len(), 1, "one namespace applied");
    let r = &results[0];
    assert_eq!(r.namespace, "fuz_auth");
    // The chain in order. These names are a **cross-spine contract**, not just
    // an ordering: `_testing_migration_tracker` diffs them against `fuz_app`'s
    // `AUTH_MIGRATIONS`, so a rename or reorder here breaks migration-identity
    // parity and the swap-freely invariant.
    assert_eq!(
        r.applied_names,
        vec![
            "full_auth_schema".to_owned(),
            "role_grant_offer_and_scoped_role_grants".to_owned(),
            "api_token_scope".to_owned(),
            "api_token_hash_unique_index".to_owned(),
            "audit_log_metadata_gin_index".to_owned(),
            "drop_session_last_seen_at".to_owned(),
            "role_grant_offer_expire_audited_at".to_owned(),
            "account_username_lowercase".to_owned(),
            "drop_provenance_stamp_foreign_keys".to_owned(),
            "audit_log_retention_index".to_owned(),
            "drop_invite_and_offer_stamp_foreign_keys".to_owned(),
        ],
    );
}

#[tokio::test]
async fn migrations_idempotent_on_second_run() {
    let pool = DB.open().await;

    run_migrations(&pool, &[AUTH_MIGRATIONS])
        .await
        .expect("first migration run");

    // Second run: no namespace returned (the result is omitted on
    // already-up-to-date namespaces, per fuz_db's contract).
    let results = run_migrations(&pool, &[AUTH_MIGRATIONS])
        .await
        .expect("second migration run");
    assert!(results.is_empty(), "second run is a no-op");
}

#[tokio::test]
async fn auth_tables_exist_after_migration() {
    let pool = DB.open().await;
    run_migrations(&pool, &[AUTH_MIGRATIONS])
        .await
        .expect("migration run");

    for table in [
        "account",
        "actor",
        "role_grant",
        "auth_session",
        "bootstrap_lock",
        "app_settings",
        "api_token",
        "audit_log",
    ] {
        let exists: bool = query_scalar(
            &pool,
            "SELECT EXISTS (
                    SELECT 1 FROM information_schema.tables
                    WHERE table_schema = 'public' AND table_name = $1
                )",
            &[&table],
        )
        .await;
        assert!(exists, "table {table} should exist after migration");
    }
}

/// The `api_token_scope` migration's compatibility path, end to end against a
/// real database.
///
/// This is the one step of the design that runs exactly once, on live data,
/// with no second chance — so it is tested against Postgres rather than
/// reasoned about. It reproduces the upgrade an existing deployment sees: a
/// token row that predates the column, then the migration, then the three
/// properties that must hold afterward.
///
/// The properties, in the order they matter:
///
/// 1. **The pre-existing token still works.** Rejecting it would break live
///    automation (`fuzf` against a deployed forge is the only known bearer
///    client), which is why the design grandfathers rather than rejects.
/// 2. **It is marked, not merely permitted.** `grandfathered: true`
///    distinguishes "predates scoping" from "someone chose full authority",
///    which is what makes the debt countable instead of invisible.
/// 3. **`NOT NULL` holds afterward.** This is the load-bearing one: it makes an
///    absent scope unrepresentable, which is precisely the permissive default
///    the scope design refuses.
#[tokio::test]
async fn api_token_scope_migration_grandfathers_existing_tokens() {
    use fuz_auth::token_scope::{TokenScope, TokenScopeDocument};

    let pool = DB.open().await;

    // Bring the DB to the state *before* token scoping by running only the
    // chain **prefix** — a faithful stand-in for a deployment that
    // bootstrapped on the older code. The chain is data, so both the prefix
    // and the expected replay tail derive from `AUTH_MIGRATIONS` itself: no
    // hand-written inverse SQL to drift, and appending a future migration
    // costs this test zero edits.
    let scope_idx = AUTH_MIGRATIONS
        .migrations
        .iter()
        .position(|m| m.name == "api_token_scope")
        .expect("api_token_scope is in the released chain");
    let pre_scope_chain = MigrationNamespace::spine(
        AUTH_MIGRATIONS.name,
        &AUTH_MIGRATIONS.migrations[..scope_idx],
    );
    run_migrations(&pool, &[pre_scope_chain])
        .await
        .expect("prefix migration run");

    // A token minted before the `api_token_scope` migration: no scope, because
    // the column does not exist yet.
    let account_id = uuid::Uuid::new_v4();
    execute_sql(
        &pool,
        "INSERT INTO account (id, username, password_hash) VALUES ($1, $2, 'x')",
        &[&account_id, &"legacy-holder"],
    )
    .await;
    execute_sql(
        &pool,
        "INSERT INTO api_token (id, account_id, name, token_hash)
         VALUES ('tok_legacy', $1, 'pre-scope token', 'legacy-hash')",
        &[&account_id],
    )
    .await;

    // Run the full chain: the outstanding tail replays, in order, starting
    // with the one under test.
    let results = run_migrations(&pool, &[AUTH_MIGRATIONS])
        .await
        .expect("scope migration run");
    let expected_tail: Vec<String> = AUTH_MIGRATIONS.migrations[scope_idx..]
        .iter()
        .map(|m| m.name.to_owned())
        .collect();
    assert_eq!(
        results[0].applied_names, expected_tail,
        "only the outstanding tail applies to an already-migrated DB",
    );

    let client = pool.get().await.expect("pool.get");
    let row = client
        .query_one(
            "SELECT scope::text FROM api_token WHERE id = 'tok_legacy'",
            &[],
        )
        .await
        .expect("read back the backfilled scope");
    let raw: String = row.get(0);
    let doc = TokenScopeDocument::parse(&raw).expect(
        "the backfilled literal must parse — the parser is fail-closed, so a drift \
                 between migrations/api_token_scope.sql and token_scope.rs silently bricks \
                 every pre-existing token",
    );

    // (1) still full authority, so live automation keeps working...
    assert_eq!(doc.to_scope(), TokenScope::Full);
    // (2) ...but marked as a debt rather than an ordinary choice.
    assert!(doc.grandfathered, "backfilled rows carry the marker");
    assert_eq!(doc.label(), "full (grandfathered)");

    // (3) and the hole is closed going forward: no row can lack a scope.
    let is_nullable: String = client
        .query_one(
            "SELECT is_nullable FROM information_schema.columns
             WHERE table_schema = 'public' AND table_name = 'api_token' AND column_name = 'scope'",
            &[],
        )
        .await
        .expect("column metadata")
        .get(0);
    assert_eq!(
        is_nullable, "NO",
        "an absent scope must be unrepresentable — a nullable column reintroduces \
         exactly the permissive default this design exists to remove",
    );
    let insert_without_scope = client
        .execute(
            "INSERT INTO api_token (id, account_id, name, token_hash)
             VALUES ('tok_no_scope', $1, 'should fail', 'another-hash')",
            &[&account_id],
        )
        .await;
    assert!(
        insert_without_scope.is_err(),
        "the database itself must refuse a scopeless token, not just the mint handler",
    );
}

/// The `account_username_lowercase` migration against a database that already
/// holds accounts: lowercase rows pass, a mixed-case row fails the migration
/// and rolls its chain back, and once that row is lowercased the chain applies
/// and the CHECK refuses a mixed-case insert from then on.
#[tokio::test]
async fn account_username_lowercase_migration_refuses_a_mixed_case_row() {
    let pool = DB.open().await;

    // the chain before the migration under test, its tail derived from the data
    let idx = AUTH_MIGRATIONS
        .migrations
        .iter()
        .position(|m| m.name == "account_username_lowercase")
        .expect("account_username_lowercase is in the released chain");
    let prefix =
        MigrationNamespace::spine(AUTH_MIGRATIONS.name, &AUTH_MIGRATIONS.migrations[..idx]);
    run_migrations(&pool, &[prefix])
        .await
        .expect("prefix migration run");
    execute_sql(
        &pool,
        "INSERT INTO account (username, password_hash) \
         VALUES ('lower_holder', 'x'), ('Mixed_Holder', 'x')",
        &[],
    )
    .await;

    // a mixed-case row fails the CHECK as it is added
    let err = run_migrations(&pool, &[AUTH_MIGRATIONS])
        .await
        .expect_err("a mixed-case username fails the migration");
    let fuz_db::DbError::Migration(fuz_db::MigrationError::Failed { name, source, .. }) = &err
    else {
        panic!("a migration failure: {err}");
    };
    assert_eq!(name, "account_username_lowercase");
    assert_eq!(
        source.code().map(tokio_postgres::error::SqlState::code),
        Some("23514"),
        "check_violation: {err}"
    );
    let applied: i64 = query_scalar(
        &pool,
        "SELECT count(*) FROM schema_version \
         WHERE namespace = 'fuz_auth' AND name = 'account_username_lowercase'",
        &[],
    )
    .await;
    assert_eq!(applied, 0, "the failed migration is not recorded");

    // lowercased, the chain applies
    execute_sql(&pool, "UPDATE account SET username = lower(username)", &[]).await;
    let results = run_migrations(&pool, &[AUTH_MIGRATIONS])
        .await
        .expect("migration run after lowercasing");
    let tail: Vec<String> = AUTH_MIGRATIONS.migrations[idx..]
        .iter()
        .map(|m| m.name.to_owned())
        .collect();
    assert_eq!(
        results[0].applied_names, tail,
        "the chain from the migration on"
    );

    let client = pool.get().await.expect("pool.get");
    let insert = client
        .execute(
            "INSERT INTO account (username, password_hash) VALUES ('Another_Mixed', 'x')",
            &[],
        )
        .await
        .expect_err("the CHECK refuses a mixed-case insert");
    assert_eq!(
        insert.code().map(tokio_postgres::error::SqlState::code),
        Some("23514")
    );
}

/// Every foreign key of the auth schema, as `(table, column, references)`,
/// sorted.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside `#[test]` fns panics on a failed read"
)]
async fn auth_foreign_keys(pool: &fuz_db::Pool) -> Vec<(String, String, String)> {
    let client = pool.get().await.expect("pool.get");
    client
        .query(
            "SELECT c.conrelid::regclass::text, a.attname::text, c.confrelid::regclass::text
             FROM pg_constraint c
             JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY(c.conkey)
             WHERE c.contype = 'f'
             ORDER BY 1, 2",
            &[],
        )
        .await
        .expect("constraint read")
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
}

/// The `drop_provenance_stamp_foreign_keys` migration, run alone over a database
/// migrated to the entry before it, holding a stamp: it drops exactly the
/// stamps' foreign keys, keeps every reference that carries meaning and the
/// stamp's value, and a stamp then names an actor no row holds.
#[tokio::test]
async fn drop_provenance_stamp_foreign_keys_drops_only_the_stamps() {
    let pool = DB.open().await;
    let idx = AUTH_MIGRATIONS
        .migrations
        .iter()
        .position(|m| m.name == "drop_provenance_stamp_foreign_keys")
        .expect("drop_provenance_stamp_foreign_keys is in the released chain");
    let prefix =
        MigrationNamespace::spine(AUTH_MIGRATIONS.name, &AUTH_MIGRATIONS.migrations[..idx]);
    run_migrations(&pool, &[prefix])
        .await
        .expect("prefix migration run");
    let granter = fuz_testing::seed_actor(&pool, "stamp_granter").await;
    let grantee = fuz_testing::seed_actor(&pool, "stamp_grantee").await;
    let grant: uuid::Uuid = query_scalar(
        &pool,
        "INSERT INTO role_grant (actor_id, role, granted_by) VALUES ($1, 'stamp_role', $2)
         RETURNING id",
        &[&grantee, &granter],
    )
    .await;
    let fk = |t: &str, c: &str, r: &str| (t.to_owned(), c.to_owned(), r.to_owned());
    let stamps = [
        fk("actor", "deleted_by", "actor"),
        fk("actor", "updated_by", "actor"),
        fk("role_grant", "granted_by", "actor"),
        fk("role_grant", "revoked_by", "actor"),
        fk("role_grant", "source_offer_id", "role_grant_offer"),
    ];
    let before = auth_foreign_keys(&pool).await;
    for stamp in &stamps {
        assert!(before.contains(stamp), "{stamp:?} before the migration");
    }

    // the entry alone, since a later one drops more
    let through =
        MigrationNamespace::spine(AUTH_MIGRATIONS.name, &AUTH_MIGRATIONS.migrations[..=idx]);
    let results = run_migrations(&pool, &[through])
        .await
        .expect("the migration");
    assert_eq!(
        results[0].applied_names,
        ["drop_provenance_stamp_foreign_keys"]
    );
    let after = auth_foreign_keys(&pool).await;
    let kept: Vec<_> = before
        .iter()
        .filter(|fk| !stamps.contains(fk))
        .cloned()
        .collect();
    assert_eq!(after, kept, "only the stamps' foreign keys are dropped");
    assert!(
        after.contains(&fk("role_grant", "actor_id", "actor")),
        "a grant's holder keeps its foreign key"
    );

    execute_sql(
        &pool,
        "DELETE FROM account WHERE username = 'stamp_granter'",
        &[],
    )
    .await;
    let granted_by: Option<uuid::Uuid> = query_scalar(
        &pool,
        "SELECT granted_by FROM role_grant WHERE id = $1",
        &[&grant],
    )
    .await;
    assert_eq!(
        granted_by,
        Some(granter),
        "the purge leaves the stamp as written"
    );
}

/// The `drop_invite_and_offer_stamp_foreign_keys` migration, run alone over a
/// database migrated to the entry before it, holding a claimed invite and an
/// accepted offer: it drops exactly three foreign keys and writes no row, and
/// each column then keeps an id that names nobody.
#[tokio::test]
async fn drop_invite_and_offer_stamp_foreign_keys_drops_only_its_three() {
    let pool = DB.open().await;
    let idx = AUTH_MIGRATIONS
        .migrations
        .iter()
        .position(|m| m.name == "drop_invite_and_offer_stamp_foreign_keys")
        .expect("drop_invite_and_offer_stamp_foreign_keys is in the released chain");
    let prefix =
        MigrationNamespace::spine(AUTH_MIGRATIONS.name, &AUTH_MIGRATIONS.migrations[..idx]);
    run_migrations(&pool, &[prefix])
        .await
        .expect("prefix migration run");
    let issuer = fuz_testing::seed_actor(&pool, "stamp_issuer").await;
    let (claimer, _) = fuz_testing::seed_account_actor(&pool, "stamp_claimer").await;
    let grantor = fuz_testing::seed_actor(&pool, "stamp_grantor").await;
    let (recipient, recipient_actor) =
        fuz_testing::seed_account_actor(&pool, "stamp_recipient").await;
    execute_sql(
        &pool,
        "INSERT INTO invite (username, created_by, claimed_by, claimed_at)
         VALUES ('stamp_invitee', $1, $2, NOW())",
        &[&issuer, &claimer],
    )
    .await;
    let grant: uuid::Uuid = query_scalar(
        &pool,
        "INSERT INTO role_grant (actor_id, role, granted_by) VALUES ($1, 'stamp_role', $2)
         RETURNING id",
        &[&recipient_actor, &grantor],
    )
    .await;
    execute_sql(
        &pool,
        "INSERT INTO role_grant_offer
           (from_actor_id, to_account_id, role, expires_at, accepted_at, resulting_role_grant_id)
         VALUES ($1, $2, 'stamp_role', NOW() + INTERVAL '1 day', NOW(), $3)",
        &[&grantor, &recipient, &grant],
    )
    .await;
    let fk = |t: &str, c: &str, r: &str| (t.to_owned(), c.to_owned(), r.to_owned());
    let dropped = [
        fk("invite", "claimed_by", "account"),
        fk("invite", "created_by", "actor"),
        fk("role_grant_offer", "resulting_role_grant_id", "role_grant"),
    ];
    let before = auth_foreign_keys(&pool).await;
    for key in &dropped {
        assert!(before.contains(key), "{key:?} before the migration");
    }

    // the entry alone, since a later one may drop more
    let through =
        MigrationNamespace::spine(AUTH_MIGRATIONS.name, &AUTH_MIGRATIONS.migrations[..=idx]);
    let results = run_migrations(&pool, &[through])
        .await
        .expect("the migration");
    assert_eq!(
        results[0].applied_names,
        ["drop_invite_and_offer_stamp_foreign_keys"]
    );
    let kept: Vec<_> = before
        .iter()
        .filter(|key| !dropped.contains(key))
        .cloned()
        .collect();
    assert_eq!(
        auth_foreign_keys(&pool).await,
        kept,
        "only the three foreign keys are dropped"
    );

    execute_sql(
        &pool,
        "DELETE FROM account WHERE username IN ('stamp_issuer', 'stamp_claimer')",
        &[],
    )
    .await;
    execute_sql(&pool, "DELETE FROM role_grant WHERE id = $1", &[&grant]).await;
    let client = pool.get().await.expect("pool.get");
    let invite = client
        .query_one("SELECT created_by, claimed_by FROM invite", &[])
        .await
        .expect("the invite");
    assert_eq!(
        (invite.get(0), invite.get(1)),
        (Some(issuer), Some(claimer)),
        "a purge leaves the invite as written"
    );
    let resulting: Option<uuid::Uuid> = client
        .query_one("SELECT resulting_role_grant_id FROM role_grant_offer", &[])
        .await
        .expect("the offer")
        .get(0);
    assert_eq!(
        resulting,
        Some(grant),
        "a grant's delete leaves the offer as written"
    );
}
