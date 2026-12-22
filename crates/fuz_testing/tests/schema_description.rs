//! `assert_schema_description` over a database holding an object of each kind a
//! description covers (`schema_description/odd.sql`).
//!
//! It is the one test here, so the command that regenerates a description
//! regenerates this one's `odd.txt`. The comparison's own tests are beside the
//! code.

use std::path::Path;

use fuz_testing::{TestEngine, TestingDbOptions, assert_schema_description};

const ODD_DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "schema_description",
    migrations: &[],
    setup_sql: Some(include_str!("schema_description/odd.sql")),
    engine: TestEngine::Postgres,
};

#[tokio::test]
#[ignore = "postgres-only: describes the schema from PostgreSQL's catalogs"]
async fn each_kind_of_object_is_described() {
    let db = ODD_DB.open().await;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/schema_description/odd.txt");
    assert_schema_description(&db, &path).await;
}
