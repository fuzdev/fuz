//! The seeded-foreign runner over the spine's own action specs
//! (`common::spine_specs`) with `fuz_testing::SPINE_ID_SEEDERS`: every masked
//! id field answers a foreign row as it answers a nil id, on the pool
//! census's pool of one, so each seeded call is held to the census's
//! offenses too. Then a planted mask bug, caught.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup"
)]

mod common;

use std::num::NonZeroUsize;
use std::sync::Arc;

use fuz_actions::ActionSpec;
use fuz_actions::server::{AppBackend, AppBackendSpec, BrowserGateSpec};
use fuz_auth::AUTH_MIGRATIONS;
use fuz_cell::CELL_MIGRATIONS;
use fuz_fact::FACT_MIGRATIONS;
use fuz_http::InputShape;
use fuz_testing::{
    IdSeedingOptions, TestAppBackendOptions, TestDb, TestEngine, TestingDbOptions,
    assert_id_seeding, check_id_seeding, test_app_backend,
};
use serde_json::{Value, json};

const MIGRATIONS: &[fuz_db::MigrationNamespace] =
    &[AUTH_MIGRATIONS, CELL_MIGRATIONS, FACT_MIGRATIONS];

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_cell_id_seeding",
    migrations: MIGRATIONS,
    setup_sql: None,
    engine: TestEngine::Any,
};

const SPEC: AppBackendSpec = AppBackendSpec {
    session_cookie_name: fuz_auth::SESSION_COOKIE_NAME,
    migration_namespaces: MIGRATIONS,
    expected_schema_json: None,
    audit_sse: None,
    browser_gates: BrowserGateSpec::DEFAULT,
};

/// A spine core on a pool of one client over `db`.
fn census_backend(db: &TestDb) -> AppBackend {
    test_app_backend(
        &SPEC,
        TestAppBackendOptions {
            database_url: db.url(),
            pool_max_size: NonZeroUsize::MIN,
            ..TestAppBackendOptions::inert(
                fuz_http::AllowedOrigins::parse("http://localhost").unwrap(),
            )
        },
    )
}

fn spine(backend: &AppBackend) -> Vec<ActionSpec> {
    common::spine_specs(
        Arc::clone(&backend.audit_emitter),
        backend.connection_closer(),
        Arc::clone(&backend.realtime),
    )
}

#[tokio::test]
async fn the_spine_passes_id_seeding() {
    let db = DB.open().await;
    assert_id_seeding(&census_backend(&db), spine, &IdSeedingOptions::default()).await;
}

/// A `cell_get` that answers `403` for a row that exists and isn't the
/// caller's, `404` for none: the existence oracle a mask closes.
/// The real spec's auth and id access, so it is masked as `cell_get` is.
fn oracle_cell_get(real: &ActionSpec) -> ActionSpec {
    ActionSpec::read_only(
        "cell_get",
        real.auth,
        InputShape::Object,
        Arc::new(|params, ctx| {
            Box::pin(async move {
                let id = params
                    .get("id")
                    .and_then(Value::as_str)
                    .and_then(|id| uuid::Uuid::parse_str(id).ok())
                    .unwrap();
                let row = ctx
                    .db
                    .query_opt("SELECT created_by FROM cell WHERE id = $1", &[&id])
                    .await
                    .unwrap();
                let actor = ctx.auth.actor().map(|c| c.actor.id);
                match row {
                    None => Err(fuz_http::not_found("cell", None)),
                    Some(row) if row.get::<_, Option<uuid::Uuid>>(0) == actor => {
                        Ok(json!({"cell": {"id": id}}))
                    }
                    Some(_) => Err(fuz_http::forbidden("not yours", None)),
                }
            })
        }),
    )
    .with_id_access(real.id_access)
}

#[tokio::test]
async fn a_planted_existence_oracle_is_caught() {
    let db = DB.open().await;
    let problems = check_id_seeding(
        &census_backend(&db),
        |backend| {
            let mut specs = spine(backend);
            let at = specs.iter().position(|s| s.method == "cell_get").unwrap();
            specs[at] = oracle_cell_get(&specs[at]);
            specs
        },
        &IdSeedingOptions::default(),
    )
    .await;
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("cell_get.id (view): a foreign id answers differently from nil")),
        "{problems:#?}"
    );
    assert_eq!(problems.len(), 1, "{problems:#?}");
}
