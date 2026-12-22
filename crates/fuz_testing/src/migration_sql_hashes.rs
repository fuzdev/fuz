//! The spine migrations' SQL texts, held to the hashes both spines keep.

use fuz_db::{MigrationNamespace, migration_checksum};
use serde_json::{Map, Value};

/// Each reserved namespace's migrations and the BLAKE3 of their SQL, a
/// byte-identical copy of `fuz_app`'s `src/test/db/migration_sql_hashes.json`.
const HASHES: &str = include_str!("migration_sql_hashes.json");

#[expect(clippy::expect_used, reason = "test helper: a committed fixture")]
fn read_hashes() -> Map<String, Value> {
    serde_json::from_str(HASHES).expect("migration_sql_hashes.json is an object")
}

/// Assert `namespace`'s migrations are the ones `migration_sql_hashes.json`
/// lists for it: the same names, each with the SQL text hashed there.
///
/// Both spines run one text per migration, and `fuz_app` holds its own texts to
/// the same file, so an edit made on one side alone fails that side's tests
/// without a checkout of the other. The hash covers the raw bytes, comments and
/// line endings included. It is the checksum the runner records
/// ([`migration_checksum`]), so the file also holds the two spines to one digest.
///
/// # Panics
///
/// When the names or a text differ, naming both sides.
pub fn assert_migration_sql_hashes(namespace: &MigrationNamespace) {
    let hashes = read_hashes();
    let mut listed: Vec<(String, String)> = hashes
        .get(namespace.name)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(name, hash)| (name.clone(), hash.as_str().unwrap_or_default().to_owned()))
        .collect();
    let mut actual: Vec<(String, String)> = namespace
        .migrations
        .iter()
        .map(|m| (m.name.to_owned(), migration_checksum(m.sql)))
        .collect();
    // a JSON object read without `preserve_order` has no order to compare
    listed.sort();
    actual.sort();
    assert_eq!(
        actual, listed,
        "a migration text both spines run changed: a released `fuz_auth` or `fuz_facts` entry is \
         never edited; for a new entry, or the editable `fuz_cell` one, edit it in fuz_app \
         (docs/migrations.md there) and copy the `.sql` file and migration_sql_hashes.json here"
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use fuz_auth::AUTH_MIGRATIONS;
    use fuz_db::{Migration, RESERVED_NAMESPACES};

    use super::*;

    #[test]
    fn the_hashes_cover_every_reserved_namespace() {
        let hashes = read_hashes();
        let listed: BTreeSet<&str> = hashes.keys().map(String::as_str).collect();
        let reserved: BTreeSet<&str> = RESERVED_NAMESPACES.iter().copied().collect();
        assert_eq!(listed, reserved);
    }

    #[test]
    #[should_panic(expected = "a migration text both spines run changed")]
    fn a_missing_migration_fails() {
        let (_, rest) = AUTH_MIGRATIONS.migrations.split_last().expect("a chain");
        assert_migration_sql_hashes(&MigrationNamespace::spine(AUTH_MIGRATIONS.name, rest));
    }

    #[test]
    #[should_panic(expected = "a migration text both spines run changed")]
    fn an_edited_text_fails() {
        let mut migrations: Vec<Migration> = AUTH_MIGRATIONS.migrations.to_vec();
        migrations[0].sql = "SELECT 1;\n";
        assert_migration_sql_hashes(&MigrationNamespace::spine(
            AUTH_MIGRATIONS.name,
            migrations.leak(),
        ));
    }
}
