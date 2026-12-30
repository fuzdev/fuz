//! PG-backed integration tests for `PgFactStore` + the fact queries.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

mod common;

use std::path::{Path, PathBuf};

use common::{fresh_db, fresh_postgres_db, held_put, insert_cell_ref, system_put};
use fuz_crypto::ContentHash;
use fuz_fact::{
    FactContent, FactError, FactReferenceColumn, FactStore, OrphanFact, PgFactStore, PutOptions,
    fact_disk_path, mint_file_fact_url, query_orphan_facts_delete, query_orphan_facts_find,
    unlink_deleted_fact_files, write_fact_atomic,
};
use fuz_testing::{LogCapture, execute_sql, seed_actor};

#[tokio::test]
async fn put_embedded_then_get_round_trips() {
    let pool = fresh_db().await;
    let store = PgFactStore::new(pool.clone());
    let data = b"hello fact";

    let hash = store
        .put(
            data,
            PutOptions {
                content_type: Some("text/plain".to_owned()),
                refs: None,
                holder: None,
            },
        )
        .await
        .expect("put");
    assert_eq!(hash, ContentHash::blake3(data));
    assert!(store.has(&hash).await.unwrap());
    assert_eq!(store.get(&hash).await.unwrap().as_deref(), Some(&data[..]));

    let meta = store.get_meta(&hash).await.unwrap().expect("meta");
    assert_eq!(meta.size, i64::try_from(data.len()).unwrap());
    assert_eq!(meta.content_type.as_deref(), Some("text/plain"));
    assert!(!meta.external);

    // Idempotent re-put → same hash, no error.
    let again = store.put(data, system_put()).await.unwrap();
    assert_eq!(again, hash);
}

#[tokio::test]
async fn put_oversize_spills_to_disk_and_serves() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let store = PgFactStore::new(pool.clone())
        .with_disk_root(facts_dir.path().to_path_buf())
        .with_threshold(8);
    let data = b"this body exceeds the eight byte embedded threshold";

    let hash = store.put(data, system_put()).await.expect("put");

    // get fetches + verifies from disk.
    assert_eq!(store.get(&hash).await.unwrap().as_deref(), Some(&data[..]));

    // open returns a streamable disk path (bounded-memory serving).
    match store.open(&hash).await.unwrap().expect("open") {
        FactContent::Disk { path, size } => {
            assert_eq!(size, i64::try_from(data.len()).unwrap());
            assert!(path.exists());
        }
        FactContent::Embedded(_) => panic!("oversize body should be disk-backed"),
    }

    let meta = store.get_meta(&hash).await.unwrap().unwrap();
    assert!(meta.external);

    // delete returns {size, external_url}; second delete is idempotent None.
    let deleted = store.delete(&hash).await.unwrap().expect("deleted row");
    assert_eq!(deleted.size, i64::try_from(data.len()).unwrap());
    assert!(deleted.external_url.is_some());
    assert!(store.delete(&hash).await.unwrap().is_none());
}

#[tokio::test]
async fn explicit_refs_are_recorded() {
    let pool = fresh_db().await;
    let store = PgFactStore::new(pool.clone());
    let target = store.put(b"target", system_put()).await.unwrap();
    let source = store
        .put(
            b"source",
            PutOptions {
                content_type: None,
                refs: Some(vec![target.clone()]),
                holder: None,
            },
        )
        .await
        .unwrap();
    let refs = store.get_refs(&source).await.unwrap();
    assert_eq!(refs, vec![target.to_prefixed()]);
}

#[tokio::test]
async fn content_naming_a_hash_records_no_refs() {
    // JSON-typed content whose body names another stored fact's address:
    // with no declared `refs`, no edge is written — the store never scans
    // content, whatever its type
    let pool = fresh_db().await;
    let store = PgFactStore::new(pool.clone());
    let json_put = || PutOptions {
        content_type: Some("application/json".to_owned()),
        refs: None,
        holder: None,
    };
    let target = store.put(b"target", system_put()).await.unwrap();
    let body = format!(r#"{{"hash":"{}"}}"#, target.to_prefixed());
    let source = store.put(body.as_bytes(), json_put()).await.unwrap();
    assert!(store.get_refs(&source).await.unwrap().is_empty());

    let streamed = format!(r#"{{"see":["{}"]}}"#, target.to_prefixed());
    let outcome = store
        .put_stream(Box::pin(streamed.as_bytes()), streamed.len(), json_put())
        .await
        .unwrap();
    assert!(store.get_refs(&outcome.hash).await.unwrap().is_empty());
}

/// A cell's `refs` keep a fact while the cell's row stands, a deleted cell's
/// included, in the preview and the sweep alike.
#[tokio::test]
async fn orphan_predicate_tracks_cell_refs() {
    let pool = fresh_db().await;
    let store = PgFactStore::new(pool.clone());
    let a = store.put(b"fact A", system_put()).await.unwrap();

    // No cell references A → orphan.
    let listed = query_orphan_facts_find(&pool.get().await.unwrap(), &[], None, 20)
        .await
        .unwrap();
    assert_eq!(listed.count, 1);

    // An active cell referencing A → A is no longer orphan.
    insert_cell_ref(&pool, &a.to_prefixed(), false).await;
    let listed = query_orphan_facts_find(&pool.get().await.unwrap(), &[], None, 20)
        .await
        .unwrap();
    assert_eq!(listed.count, 0);

    // B is referenced only by a soft-deleted cell, which keeps it. The sweep
    // under a far-future cutoff takes C alone, which nothing references.
    let b = store.put(b"fact B", system_put()).await.unwrap();
    insert_cell_ref(&pool, &b.to_prefixed(), true).await;
    let c = store.put(b"fact C", system_put()).await.unwrap();
    let client = pool.get().await.unwrap();
    assert_eq!(
        listed_orphans(&client, &[]).await,
        (1, vec![c.to_prefixed()])
    );
    let deleted = query_orphan_facts_delete(&client, &[], "2999-01-01T00:00:00Z")
        .await
        .unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].hash, c.to_prefixed());
    assert!(store.has(&a).await.unwrap());
    assert!(store.has(&b).await.unwrap());

    // the deleted cell's row gone, B is an orphan
    execute_sql(&pool, "DELETE FROM cell WHERE deleted_at IS NOT NULL", &[]).await;
    assert_eq!(
        listed_orphans(&client, &[]).await,
        (1, vec![b.to_prefixed()])
    );
}

/// An app's typed references to facts, as the orphan queries take them: two
/// tables, each with the contract `FactReferenceColumn` states (a foreign key
/// to `fact(hash)`, `RESTRICT`, and an index on the column).
const ATTACHMENT_REFERENCES: &[FactReferenceColumn] = &[
    FactReferenceColumn {
        table: "attachment",
        column: "hash",
    },
    FactReferenceColumn {
        table: "avatar",
        column: "image_hash",
    },
];

/// Create the tables [`ATTACHMENT_REFERENCES`] names.
async fn create_reference_tables(pool: &fuz_db::Pool) {
    execute_sql(
        pool,
        "CREATE TABLE attachment ( \
           id SERIAL PRIMARY KEY, \
           hash TEXT NOT NULL REFERENCES fact(hash) ON DELETE RESTRICT \
         ); \
         CREATE INDEX idx_attachment_hash ON attachment (hash); \
         CREATE TABLE avatar ( \
           id SERIAL PRIMARY KEY, \
           image_hash TEXT REFERENCES fact(hash) ON DELETE RESTRICT \
         ); \
         CREATE INDEX idx_avatar_image_hash ON avatar (image_hash);",
        &[],
    )
    .await;
}

/// The orphan hashes the preview samples under `references`, sorted.
async fn listed_orphans(
    client: &impl deadpool_postgres::GenericClient,
    references: &[FactReferenceColumn],
) -> (i64, Vec<String>) {
    let listed = query_orphan_facts_find(client, references, None, 20)
        .await
        .unwrap();
    let mut hashes: Vec<String> = listed.sample.into_iter().map(|s| s.hash).collect();
    hashes.sort();
    (listed.count, hashes)
}

#[tokio::test]
async fn orphan_predicate_counts_reference_columns() {
    let pool = fresh_db().await;
    create_reference_tables(&pool).await;
    let store = PgFactStore::new(pool.clone());
    let attached = store.put(b"attached", system_put()).await.unwrap();
    let avatar = store.put(b"avatar", system_put()).await.unwrap();
    let unreferenced = store.put(b"unreferenced", system_put()).await.unwrap();
    let client = pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO attachment (hash) VALUES ($1)",
            &[&attached.to_prefixed()],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO avatar (image_hash) VALUES ($1), (NULL)",
            &[&avatar.to_prefixed()],
        )
        .await
        .unwrap();

    // Each column keeps its fact: only the fact nothing names is an orphan,
    // in the count, the sample, and the sweep alike.
    assert_eq!(
        listed_orphans(&client, ATTACHMENT_REFERENCES).await,
        (1, vec![unreferenced.to_prefixed()])
    );
    // Told of one table only, the preview counts the other's fact too.
    let mut both = vec![avatar.to_prefixed(), unreferenced.to_prefixed()];
    both.sort();
    assert_eq!(
        listed_orphans(&client, &ATTACHMENT_REFERENCES[..1]).await,
        (2, both)
    );
    let deleted = query_orphan_facts_delete(&client, ATTACHMENT_REFERENCES, "2999-01-01T00:00:00Z")
        .await
        .unwrap();
    assert_eq!(
        deleted.into_iter().map(|o| o.hash).collect::<Vec<_>>(),
        vec![unreferenced.to_prefixed()]
    );
    assert!(store.has(&attached).await.unwrap());
    assert!(store.has(&avatar).await.unwrap());
    assert!(!store.has(&unreferenced).await.unwrap());

    // Dropping the reference lets the fact go.
    client.execute("DELETE FROM attachment", &[]).await.unwrap();
    assert_eq!(
        listed_orphans(&client, ATTACHMENT_REFERENCES).await,
        (1, vec![attached.to_prefixed()])
    );
    let deleted = query_orphan_facts_delete(&client, ATTACHMENT_REFERENCES, "2999-01-01T00:00:00Z")
        .await
        .unwrap();
    assert_eq!(deleted.len(), 1);
    assert!(!store.has(&attached).await.unwrap());
}

#[tokio::test]
async fn a_sweep_not_told_of_a_reference_column_fails_on_its_foreign_key() {
    // The `RESTRICT` the contract names: a sweep that omits a referencing
    // table selects its fact as an orphan, and the delete refuses on the
    // foreign key — loud, never the app's row cascaded away.
    let pool = fresh_db().await;
    create_reference_tables(&pool).await;
    let store = PgFactStore::new(pool.clone());
    let attached = store.put(b"attached", system_put()).await.unwrap();
    let mut client = pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO attachment (hash) VALUES ($1)",
            &[&attached.to_prefixed()],
        )
        .await
        .unwrap();
    let tx = client.transaction().await.unwrap();
    let error = query_orphan_facts_delete(&tx, &[], "2999-01-01T00:00:00Z")
        .await
        .expect_err("the foreign key refuses the delete");
    assert!(matches!(error, FactError::Db(_)), "{error:?}");
    tx.rollback().await.unwrap();
    assert!(store.has(&attached).await.unwrap());
}

#[tokio::test]
async fn orphan_queries_refuse_an_invalid_reference_identifier() {
    let pool = fresh_db().await;
    let store = PgFactStore::new(pool.clone());
    let fact = store.put(b"kept", system_put()).await.unwrap();
    let client = pool.get().await.unwrap();
    let single = |table, column| vec![FactReferenceColumn { table, column }];
    // the same cases as the unit test's list, on both twins
    let invalid: Vec<Vec<FactReferenceColumn>> = vec![
        single("attachment; DROP TABLE fact", "hash"),
        single("attachment", "hash = hash OR TRUE"),
        single("public.attachment", "hash"),
        single("\"attachment\"", "hash"),
        single("1attachment", "hash"),
        single("attachmént", "hash"),
        single("", "hash"),
        single("attachment", ""),
        // one bad reference refuses the whole call, wherever it sits
        vec![
            FactReferenceColumn {
                table: "cell",
                column: "refs",
            },
            FactReferenceColumn {
                table: "",
                column: "hash",
            },
        ],
    ];
    for references in &invalid {
        let listed = query_orphan_facts_find(&client, references, None, 20).await;
        assert!(
            matches!(listed, Err(FactError::InvalidReferenceColumn(_))),
            "list: {references:?} → {listed:?}"
        );
        let deleted = query_orphan_facts_delete(&client, references, "2999-01-01T00:00:00Z").await;
        assert!(
            matches!(deleted, Err(FactError::InvalidReferenceColumn(_))),
            "delete: {references:?} → {deleted:?}"
        );
    }
    // refused before any SQL ran: the fact, an orphan, is still there
    assert!(store.has(&fact).await.unwrap());
}

/// A reference naming the fact store's own table is refused before any SQL:
/// one to `fact` itself would keep every fact, so a sweep would delete none.
#[tokio::test]
async fn a_reference_to_the_fact_stores_own_table_is_refused() {
    let pool = fresh_db().await;
    let store = PgFactStore::new(pool.clone());
    let fact = store.put(b"kept", system_put()).await.unwrap();
    let client = pool.get().await.unwrap();
    // the same cases as fuz_app's suite's
    for table in ["fact", "FACT", "fact_ref", "fact_holder", "memo"] {
        let references = [FactReferenceColumn {
            table,
            column: "hash",
        }];
        let listed = query_orphan_facts_find(&client, &references, None, 20).await;
        assert!(
            matches!(listed, Err(FactError::ReservedReferenceTable(t)) if t == table),
            "list: {table} → {listed:?}"
        );
        let deleted = query_orphan_facts_delete(&client, &references, "2999-01-01T00:00:00Z").await;
        assert!(
            matches!(deleted, Err(FactError::ReservedReferenceTable(t)) if t == table),
            "delete: {table} → {deleted:?}"
        );
    }
    assert!(store.has(&fact).await.unwrap());
}

/// An uncommitted row referencing a fact holds the `fact` row `FOR KEY SHARE`
/// through its foreign key check, so the sweep's `FOR UPDATE SKIP LOCKED`
/// skips the fact — the row isn't visible to the predicate yet, and the lock
/// is what keeps the fact. Once the row commits, the predicate keeps it.
#[tokio::test]
async fn a_sweep_skips_a_fact_an_uncommitted_reference_holds() {
    let pool = fresh_db().await;
    create_reference_tables(&pool).await;
    let store = PgFactStore::new(pool.clone());
    let attached = store.put(b"attached", system_put()).await.unwrap();
    age_fact_rows(&pool).await;

    let mut insert_client = pool.get().await.unwrap();
    let insert = insert_client.transaction().await.unwrap();
    insert
        .execute(
            "INSERT INTO attachment (hash) VALUES ($1)",
            &[&attached.to_prefixed()],
        )
        .await
        .unwrap();

    let mut sweep_client = pool.get().await.unwrap();
    let sweep = sweep_client.transaction().await.unwrap();
    let swept = query_orphan_facts_delete(&sweep, ATTACHMENT_REFERENCES, "2999-01-01T00:00:00Z")
        .await
        .unwrap();
    assert!(swept.is_empty(), "the sweep skips the held fact: {swept:?}");
    sweep.commit().await.unwrap();
    insert.commit().await.unwrap();

    let client = pool.get().await.unwrap();
    assert_eq!(
        listed_orphans(&client, ATTACHMENT_REFERENCES).await,
        (0, Vec::new())
    );
    assert!(store.has(&attached).await.unwrap());
}

/// A fact a committed reference names is never a sweep candidate, so the
/// sweep leaves it unlocked: a write referencing it meanwhile doesn't wait.
/// Pins the reference predicate in the sweep's lock step; the recheck's copy
/// has no deterministic test, and `RESTRICT` makes a miss there fail loudly.
#[tokio::test]
#[ignore = "postgres-only: observes a row lock (NOWAIT)"]
async fn a_sweep_leaves_a_referenced_fact_unlocked() {
    let pool = fresh_postgres_db().await;
    create_reference_tables(&pool).await;
    let store = PgFactStore::new(pool.clone());
    let attached = store.put(b"attached", system_put()).await.unwrap();
    age_fact_rows(&pool).await;
    execute_sql(
        &pool,
        "INSERT INTO attachment (hash) VALUES ($1)",
        &[&attached.to_prefixed()],
    )
    .await;

    let mut sweep_client = pool.get().await.unwrap();
    let sweep = sweep_client.transaction().await.unwrap();
    let swept = query_orphan_facts_delete(&sweep, ATTACHMENT_REFERENCES, "2999-01-01T00:00:00Z")
        .await
        .unwrap();
    assert!(swept.is_empty(), "{swept:?}");
    // fails at once if the sweep, still open, holds the fact's row
    execute_sql(
        &pool,
        "SELECT hash FROM fact WHERE hash = $1 FOR KEY SHARE NOWAIT",
        &[&attached.to_prefixed()],
    )
    .await;
    sweep.commit().await.unwrap();
}

/// An insert reaching a fact a sweep has deleted but not committed waits on
/// the fact row through its foreign key check, then fails it once the delete
/// commits: the app's write is refused, never left naming a missing fact.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_reference_insert_waits_out_a_sweep_and_fails_its_foreign_key() {
    let pool = fresh_postgres_db().await;
    create_reference_tables(&pool).await;
    let store = PgFactStore::new(pool.clone());
    let doomed = store.put(b"doomed", system_put()).await.unwrap();
    age_fact_rows(&pool).await;

    let mut sweep_client = pool.get().await.unwrap();
    let sweep = sweep_client.transaction().await.unwrap();
    let swept = query_orphan_facts_delete(&sweep, ATTACHMENT_REFERENCES, "2999-01-01T00:00:00Z")
        .await
        .unwrap();
    assert_eq!(swept.len(), 1);
    let sweep_pid = fuz_testing::backend_pid(&sweep).await;
    let insert = tokio::spawn({
        let pool = pool.clone();
        let hash = doomed.to_prefixed();
        async move {
            pool.get()
                .await
                .unwrap()
                .execute("INSERT INTO attachment (hash) VALUES ($1)", &[&hash])
                .await
        }
    });
    let waited = fuz_testing::until_blocked_by_or(
        &pool,
        sweep_pid,
        || insert.is_finished(),
        "the insert's foreign key check waits on the sweep's lock",
    )
    .await;
    assert!(waited, "the insert finished first: {:?}", insert.await);
    sweep.commit().await.unwrap();
    let error = insert
        .await
        .unwrap()
        .expect_err("the foreign key check fails");
    assert_eq!(
        error.code(),
        Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
    );
    assert!(!store.has(&doomed).await.unwrap());
}

/// Backdate every `fact` and `fact_holder` row two days, so each reads as
/// past a one-hour grace cutoff.
async fn age_fact_rows(pool: &fuz_db::Pool) {
    for table in ["fact", "fact_holder"] {
        execute_sql(
            pool,
            &format!("UPDATE {table} SET created_at = NOW() - INTERVAL '2 days'"),
            &[],
        )
        .await;
    }
}

/// The orphan hashes past a one-hour cutoff, through both the preview and
/// the sweep (asserted to agree), sorted. The sweep runs in a transaction it
/// rolls back, so the rows stay for the next look.
async fn orphans_past_an_hour(pool: &fuz_db::Pool) -> Vec<String> {
    let mut client = pool.get().await.unwrap();
    let cutoff: String = client
        .query_one("SELECT (NOW() - INTERVAL '1 hour')::text", &[])
        .await
        .unwrap()
        .get(0);
    let preview = query_orphan_facts_find(&client, &[], Some(&cutoff), 20)
        .await
        .unwrap();
    let mut listed: Vec<String> = preview.sample.into_iter().map(|s| s.hash).collect();
    let tx = client.transaction().await.unwrap();
    let selected: Vec<String> = query_orphan_facts_delete(&tx, &[], &cutoff)
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.hash)
        .collect();
    tx.rollback().await.unwrap();
    listed.sort();
    assert!(
        selected.is_sorted(),
        "the sweep returns its rows in hash order"
    );
    assert_eq!(listed, selected, "the preview and the sweep disagree");
    assert_eq!(
        preview.count,
        i64::try_from(selected.len()).unwrap(),
        "the preview count and the sweep disagree"
    );
    selected
}

#[tokio::test]
async fn orphan_cutoff_keeps_a_fact_put_within_the_window() {
    // A dedup put adds no `fact` row, so `fact.created_at` stays old; the
    // holder row's `created_at` is what marks the fact as recently put.
    let pool = fresh_db().await;
    let alice = seed_actor(&pool, "alice").await;
    let bob = seed_actor(&pool, "bob").await;
    let store = PgFactStore::new(pool.clone());
    let reuploaded = store.put(b"re-uploaded", held_put(alice)).await.unwrap();
    let repeated = store.put(b"repeated", held_put(alice)).await.unwrap();
    let stale = store.put(b"stale", held_put(alice)).await.unwrap();
    let seeded = store.put(b"seeded", system_put()).await.unwrap();
    age_fact_rows(&pool).await;

    // Every row is old: all four are past the cutoff.
    let mut all = vec![
        reuploaded.to_prefixed(),
        repeated.to_prefixed(),
        stale.to_prefixed(),
        seeded.to_prefixed(),
    ];
    all.sort();
    assert_eq!(orphans_past_an_hour(&pool).await, all);

    // A second actor re-uploads one (a dedup hit, a fresh holder row), and the
    // first actor repeats its own put of another (refreshing its row).
    store.put(b"re-uploaded", held_put(bob)).await.unwrap();
    store.put(b"repeated", held_put(alice)).await.unwrap();

    // Both are kept; the old orphan whose holders are all old, and the old
    // system-put orphan, are still swept.
    let mut swept = vec![stale.to_prefixed(), seeded.to_prefixed()];
    swept.sort();
    assert_eq!(orphans_past_an_hour(&pool).await, swept);

    // The cutoff is the whole grace filter: the unfiltered preview counts all.
    let client = pool.get().await.unwrap();
    assert_eq!(
        query_orphan_facts_find(&client, &[], None, 20)
            .await
            .unwrap()
            .count,
        4
    );
}

// -- get on a disk-backed row --
//
// `PgFactStore::get` reads a disk-backed fact's bytes from the facts dir, then
// **re-hashes them and compares to the stored `ContentHash`**. A mismatch is the
// store's integrity guard against a CAS file whose bytes drifted (or were
// tampered) out from under the address — it logs and returns `Ok(None)` (treat
// as unavailable), never the wrong bytes. A row whose bytes cannot be read at
// all gets the same `Ok(None)`, not an error: the file is gone, the path is not
// a readable file, the `external_url` is not `file:<shard>/<rest>`, or the
// store has no facts dir. Each test reads the fact back successfully first (or
// beside the refused read), so the `None` is the case under test and not a
// missing row or an empty disk.

/// The embedded threshold the disk-backed tests run at — small enough that
/// [`DISK_BODY`] spills.
const DISK_THRESHOLD: usize = 8;

/// A body over [`DISK_THRESHOLD`].
const DISK_BODY: &[u8] = b"the canonical bytes this address commits to";

/// A store whose bodies over [`DISK_THRESHOLD`] land in the disk CAS under
/// `facts_dir`.
fn disk_store(pool: fuz_db::Pool, facts_dir: &Path) -> PgFactStore {
    PgFactStore::new(pool)
        .with_disk_root(facts_dir.to_path_buf())
        .with_threshold(DISK_THRESHOLD)
}

/// Where the disk CAS keeps `hash` under `facts_dir`.
fn cas_path(facts_dir: &Path, hash: &ContentHash) -> PathBuf {
    let (shard, rest) = fact_disk_path(hash).expect("blake3 hash");
    facts_dir.join(shard).join(rest)
}

/// Seed a `fact` row addressed by `hash` whose bytes live off-row at
/// `external_url` (no embedded bytes), so `get` takes the disk read + verify
/// path. Writes the URL as given, which the store's own writers never do for
/// anything but `file:<shard>/<rest>`.
async fn seed_external_row(pool: &fuz_db::Pool, hash: &ContentHash, external_url: &str, size: i64) {
    execute_sql(
        pool,
        "INSERT INTO fact (hash, external_url, content_type, size) VALUES ($1, $2, $3, $4)",
        &[&hash.to_prefixed(), &external_url, &"text/plain", &size],
    )
    .await;
}

#[tokio::test]
async fn get_external_verify_mismatch_is_none() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let store = disk_store(pool.clone(), facts_dir.path());
    let hash = store.put(DISK_BODY, system_put()).await.unwrap();
    let path = cas_path(facts_dir.path(), &hash);

    // Positive control: the bytes on disk re-hash to the address and are served.
    assert_eq!(store.get(&hash).await.unwrap().as_deref(), Some(DISK_BODY));

    // The CAS file now holds different bytes of the same length under the same
    // address — re-hashing fails the equality check and `get` masks them as
    // not-found rather than serving the wrong bytes.
    let mut tampered = DISK_BODY.to_vec();
    tampered[0] ^= 0xff;
    std::fs::write(&path, &tampered).unwrap();
    assert_eq!(store.get(&hash).await.unwrap(), None);
    // The row is still there: the `None` is the verify, not a vanished fact.
    assert!(store.has(&hash).await.unwrap());
}

#[tokio::test]
async fn get_external_missing_file_is_none() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let store = disk_store(pool.clone(), facts_dir.path());
    // Written through the streaming door, which spills to the same CAS.
    let outcome = store
        .put_stream(Box::pin(DISK_BODY), DISK_BODY.len(), system_put())
        .await
        .unwrap();
    let hash = outcome.hash;
    assert_eq!(hash, ContentHash::blake3(DISK_BODY));
    let path = cas_path(facts_dir.path(), &hash);
    assert_eq!(store.get(&hash).await.unwrap().as_deref(), Some(DISK_BODY));

    std::fs::remove_file(&path).unwrap();
    assert_eq!(store.get(&hash).await.unwrap(), None);
    assert!(store.has(&hash).await.unwrap());
    // `open` resolves the path without touching the file.
    assert!(matches!(
        store.open(&hash).await.unwrap(),
        Some(FactContent::Disk { path: p, .. }) if p == path
    ));
}

#[tokio::test]
async fn get_external_unreadable_file_is_none() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let store = disk_store(pool.clone(), facts_dir.path());
    let hash = store.put(DISK_BODY, system_put()).await.unwrap();
    let path = cas_path(facts_dir.path(), &hash);
    assert_eq!(store.get(&hash).await.unwrap().as_deref(), Some(DISK_BODY));

    // A directory where the CAS file was: the path exists, so this is an I/O
    // error on the read and not the missing-file case.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(store.get(&hash).await.unwrap(), None);
}

#[tokio::test]
async fn get_external_non_file_url_is_none() {
    // Two rows over the same facts dir, each with its bytes sitting at the
    // canonical `<shard>/<rest>` path. One row names them by the canonical
    // `file:` URL; the other by the same `<shard>/<rest>` under another scheme.
    // Only the scheme differs, so a reader that resolved the second row would
    // find intact bytes that verify.
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let dir = facts_dir.path();
    let size = i64::try_from(DISK_BODY.len()).unwrap();

    let canonical_hash = ContentHash::blake3(DISK_BODY);
    let canonical_url = write_fact_atomic(dir, &canonical_hash, DISK_BODY)
        .await
        .unwrap();
    seed_external_row(&pool, &canonical_hash, &canonical_url, size).await;

    let other_body: &[u8] = b"bytes a row names under some other scheme";
    let other_hash = ContentHash::blake3(other_body);
    let other_file_url = write_fact_atomic(dir, &other_hash, other_body)
        .await
        .unwrap();
    let other_url = other_file_url.replacen("file:", "s3:", 1);
    assert_ne!(other_url, other_file_url);
    seed_external_row(
        &pool,
        &other_hash,
        &other_url,
        i64::try_from(other_body.len()).unwrap(),
    )
    .await;
    assert!(cas_path(dir, &other_hash).is_file());

    let store = disk_store(pool.clone(), dir);
    // The seeded canonical row reads: the fixture serves.
    assert_eq!(
        store.get(&canonical_hash).await.unwrap().as_deref(),
        Some(DISK_BODY)
    );
    assert!(matches!(
        store.open(&canonical_hash).await.unwrap(),
        Some(FactContent::Disk { .. })
    ));

    // The non-`file:` row is not read.
    assert_eq!(store.get(&other_hash).await.unwrap(), None);
    assert!(store.open(&other_hash).await.unwrap().is_none());
}

#[tokio::test]
async fn external_url_naming_another_facts_file_is_not_read() {
    // A row for one hash whose `external_url` is another stored fact's
    // canonical `file:` URL. The shape is valid and the file is intact, so only
    // the hash-to-path binding refuses it: `open` streams without re-hashing,
    // and would otherwise hand out the other fact's bytes under this address.
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let dir = facts_dir.path();
    let store = disk_store(pool.clone(), dir);
    let other_hash = store.put(DISK_BODY, system_put()).await.unwrap();
    let other_url = mint_file_fact_url(&other_hash).unwrap();
    assert!(cas_path(dir, &other_hash).is_file());

    let hash = ContentHash::blake3(b"bytes this row claims to address");
    seed_external_row(&pool, &hash, &other_url, 1).await;

    // positive control: the other fact itself reads through both doors
    assert_eq!(
        store.get(&other_hash).await.unwrap().as_deref(),
        Some(DISK_BODY)
    );
    assert!(matches!(
        store.open(&other_hash).await.unwrap(),
        Some(FactContent::Disk { .. })
    ));
    assert_eq!(store.get(&hash).await.unwrap(), None);
    assert!(store.open(&hash).await.unwrap().is_none());
}

#[tokio::test]
async fn get_external_without_facts_dir_is_none() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let writer = disk_store(pool.clone(), facts_dir.path());
    let hash = writer.put(DISK_BODY, system_put()).await.unwrap();
    assert_eq!(writer.get(&hash).await.unwrap().as_deref(), Some(DISK_BODY));

    // The same row through a store with no facts dir: it sees a disk-backed
    // fact it has no way to read.
    let store = PgFactStore::new(pool.clone());
    assert!(store.get_meta(&hash).await.unwrap().expect("meta").external);
    assert_eq!(store.get(&hash).await.unwrap(), None);
    assert!(matches!(
        store.open(&hash).await,
        Err(FactError::Internal(_))
    ));
}

// -- unlinking a sweep's files --
//
// The sweep deletes rows in a transaction and `unlink_deleted_fact_files`
// removes their files once it has committed.

/// Sweep every orphan in a transaction of its own and commit it.
async fn sweep_all(pool: &fuz_db::Pool) -> Vec<OrphanFact> {
    let mut client = pool.get().await.unwrap();
    let tx = client.transaction().await.unwrap();
    let swept = query_orphan_facts_delete(&tx, &[], "2999-01-01T00:00:00Z")
        .await
        .unwrap();
    fuz_db::commit_checked(tx).await.unwrap();
    swept
}

#[tokio::test]
async fn a_swept_facts_file_is_unlinked() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let dir = facts_dir.path().to_path_buf();
    let store = disk_store(pool.clone(), &dir);
    let on_disk = store.put(DISK_BODY, system_put()).await.unwrap();
    let embedded = store.put(b"small", system_put()).await.unwrap();
    let kept = store
        .put(b"a body a cell names", system_put())
        .await
        .unwrap();
    insert_cell_ref(&pool, &kept.to_prefixed(), false).await;

    let swept = sweep_all(&pool).await;
    let mut hashes = vec![on_disk.to_prefixed(), embedded.to_prefixed()];
    hashes.sort();
    assert_eq!(
        swept.iter().map(|f| f.hash.clone()).collect::<Vec<_>>(),
        hashes
    );
    assert!(
        cas_path(&dir, &on_disk).is_file(),
        "the sweep unlinks nothing"
    );

    // spawned over owned values, as a caller that defers it past a commit does
    let unlinked = tokio::spawn({
        let (pool, dir) = (pool.clone(), dir.clone());
        async move {
            let client = pool.get().await.unwrap();
            unlink_deleted_fact_files(&client, &dir, &swept).await
        }
    })
    .await
    .unwrap();
    assert_eq!(unlinked, 1, "the embedded fact has no file");
    assert!(!cas_path(&dir, &on_disk).exists());
    assert!(cas_path(&dir, &kept).is_file());
}

#[tokio::test]
async fn a_swept_fact_put_again_keeps_its_file() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let dir = facts_dir.path();
    let store = disk_store(pool.clone(), dir);
    let put_again = store.put(DISK_BODY, system_put()).await.unwrap();
    let gone = store.put(b"a body put once", system_put()).await.unwrap();
    let swept = sweep_all(&pool).await;
    assert_eq!(swept.len(), 2);

    // the same bytes put between the sweep's commit and the unlinks
    store.put(DISK_BODY, system_put()).await.unwrap();

    let client = pool.get().await.unwrap();
    assert_eq!(unlink_deleted_fact_files(&client, dir, &swept).await, 1);
    assert_eq!(
        store.get(&put_again).await.unwrap().as_deref(),
        Some(DISK_BODY),
        "the file is the second put's"
    );
    assert!(!cas_path(dir, &gone).exists());
}

#[tokio::test]
async fn a_missing_file_stops_no_other_unlink() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let dir = facts_dir.path();
    let store = disk_store(pool.clone(), dir);
    for body in [
        &b"the first body"[..],
        b"the second body",
        b"the third body",
    ] {
        store.put(body, system_put()).await.unwrap();
    }
    let swept = sweep_all(&pool).await;
    let paths: Vec<PathBuf> = swept
        .iter()
        .map(|f| cas_path(dir, &ContentHash::parse_fact_hash(&f.hash).unwrap()))
        .collect();
    assert_eq!(paths.len(), 3);
    // the first in the sweep's order can't be unlinked, the second is gone
    std::fs::remove_file(&paths[0]).unwrap();
    std::fs::create_dir(&paths[0]).unwrap();
    std::fs::remove_file(&paths[1]).unwrap();

    let client = pool.get().await.unwrap();
    assert_eq!(unlink_deleted_fact_files(&client, dir, &swept).await, 1);
    assert!(!paths[2].exists());
    // running it again finds nothing left to remove
    assert_eq!(unlink_deleted_fact_files(&client, dir, &swept).await, 0);
}

#[tokio::test]
async fn a_failed_read_of_the_facts_unlinks_nothing() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let dir = facts_dir.path();
    let store = disk_store(pool.clone(), dir);
    let hash = store.put(DISK_BODY, system_put()).await.unwrap();
    let swept = sweep_all(&pool).await;

    // an aborted transaction refuses the read
    let mut client = pool.get().await.unwrap();
    let tx = client.transaction().await.unwrap();
    tx.execute("SELECT no_such_column FROM fact", &[])
        .await
        .unwrap_err();
    let log = LogCapture::start();
    assert_eq!(unlink_deleted_fact_files(&tx, dir, &swept).await, 0);
    assert_eq!(log.at(tracing::Level::WARN).len(), 1, "{:#?}", log.events());
    drop(log);
    assert!(cas_path(dir, &hash).is_file());

    tx.rollback().await.unwrap();
    assert_eq!(unlink_deleted_fact_files(&client, dir, &swept).await, 1);
}

#[tokio::test]
async fn a_swept_url_that_is_not_its_own_facts_file_unlinks_nothing() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let dir = facts_dir.path();
    let store = disk_store(pool.clone(), dir);
    let live = store.put(DISK_BODY, system_put()).await.unwrap();
    insert_cell_ref(&pool, &live.to_prefixed(), false).await;
    let outside = dir.join("outside");
    std::fs::write(&outside, b"not a fact").unwrap();

    let live_url = mint_file_fact_url(&live).unwrap();
    let names_live = ContentHash::blake3(b"a row naming the live fact's file");
    seed_external_row(&pool, &names_live, &live_url, 1).await;
    let names_outside = ContentHash::blake3(b"a row naming a file outside the layout");
    seed_external_row(&pool, &names_outside, "file:ab/../outside", 1).await;

    let swept = sweep_all(&pool).await;
    assert_eq!(swept.len(), 2);
    let client = pool.get().await.unwrap();
    let log = LogCapture::start();
    assert_eq!(unlink_deleted_fact_files(&client, dir, &swept).await, 0);
    assert!(cas_path(dir, &live).is_file());
    assert!(outside.is_file());

    // one report each, naming neither the row's URL nor a hash
    assert_eq!(log.at(tracing::Level::ERROR).len(), 1);
    assert_eq!(log.at(tracing::Level::WARN).len(), 1);
    for event in log.events() {
        let line = event.to_string();
        for text in [&names_live, &names_outside, &live].map(ContentHash::to_hex) {
            assert!(!line.contains(&text[2..]), "{line}");
        }
        assert!(!line.contains("outside"), "{line}");
    }
}

/// A row whose hash is no fact hash names no file, whatever its URL says: it is
/// refused before any query, and one beside it is still unlinked.
#[tokio::test]
async fn a_swept_hash_that_is_not_a_fact_hash_unlinks_nothing() {
    let pool = fresh_db().await;
    let facts_dir = tempfile::tempdir().unwrap();
    let dir = facts_dir.path();
    let store = disk_store(pool.clone(), dir);
    let live = store.put(DISK_BODY, system_put()).await.unwrap();
    let hex = live.to_hex();
    let malformed: Vec<OrphanFact> = [
        format!("sha256:{hex}"),
        format!("blake3:{}", hex.to_ascii_uppercase()),
        hex.clone(),
    ]
    .into_iter()
    .map(|hash| OrphanFact {
        hash,
        size: 1,
        external_url: mint_file_fact_url(&live),
    })
    .collect();

    // an aborted transaction refuses a query, and that refusal logs a line
    let mut client = pool.get().await.unwrap();
    let tx = client.transaction().await.unwrap();
    tx.execute("SELECT no_such_column FROM fact", &[])
        .await
        .unwrap_err();
    let log = LogCapture::start();
    assert_eq!(unlink_deleted_fact_files(&tx, dir, &malformed).await, 0);
    let events = log.events();
    drop(log);
    tx.rollback().await.unwrap();
    assert!(cas_path(dir, &live).is_file());

    // one report each, naming neither the row's URL nor its hash
    assert_eq!(events.len(), malformed.len(), "{events:#?}");
    for event in &events {
        assert_eq!(event.level, tracing::Level::WARN);
        assert_eq!(
            event.message,
            "a deleted fact's hash is not a fact hash; not unlinking its file"
        );
        assert!(event.fields.is_empty(), "{event}");
    }

    let gone = store.put(b"a body swept", system_put()).await.unwrap();
    insert_cell_ref(&pool, &live.to_prefixed(), false).await;
    let batch = [malformed, sweep_all(&pool).await].concat();
    assert_eq!(unlink_deleted_fact_files(&client, dir, &batch).await, 1);
    assert!(!cas_path(dir, &gone).exists());
    assert!(cas_path(dir, &live).is_file());
}

// -- holders --
//
// Every put that names a holder records `(actor, hash)` in `fact_holder` — a
// fresh insert and a dedup hit alike — and the rows go with their actor or
// fact. (The admission read is `fuz_cell_actions`'s, tested there.)

/// An empty hash list, for `assert_eq!` against one.
const NONE_HELD: [String; 0] = [];

/// The hashes `actor` holds, sorted.
async fn held_by(pool: &fuz_db::Pool, actor: uuid::Uuid) -> Vec<String> {
    let client = pool.get().await.unwrap();
    let rows = client
        .query(
            "SELECT hash FROM fact_holder WHERE actor_id = $1 ORDER BY hash",
            &[&actor],
        )
        .await
        .unwrap();
    rows.iter().map(|r| r.get(0)).collect()
}

#[tokio::test]
async fn put_records_the_holder_on_insert_and_on_a_dedup_hit() {
    let pool = fresh_db().await;
    let first = seed_actor(&pool, "first").await;
    let second = seed_actor(&pool, "second").await;
    let facts_dir = tempfile::tempdir().unwrap();
    let store = disk_store(pool.clone(), facts_dir.path());

    // A system put records nobody.
    let system = store.put(b"seeded", system_put()).await.unwrap();
    assert_eq!(held_by(&pool, first).await, NONE_HELD);

    // The first actor's put of new bytes makes it a holder.
    let hash = store.put(b"shared bytes", held_put(first)).await.unwrap();
    assert_eq!(held_by(&pool, first).await, vec![hash.to_prefixed()]);
    assert_eq!(held_by(&pool, second).await, NONE_HELD);

    // The second actor brings identical bytes: the fact row dedups, and the
    // second actor becomes a holder too.
    let again = store.put(b"shared bytes", held_put(second)).await.unwrap();
    assert_eq!(again, hash);
    assert_eq!(held_by(&pool, second).await, vec![hash.to_prefixed()]);

    // A repeat put by a holder is idempotent.
    store.put(b"shared bytes", held_put(first)).await.unwrap();
    assert_eq!(held_by(&pool, first).await, vec![hash.to_prefixed()]);

    // The streaming door records the holder too, through a disk spill and
    // through a dedup of the system-put fact.
    let streamed = store
        .put_stream(Box::pin(DISK_BODY), DISK_BODY.len(), held_put(second))
        .await
        .unwrap();
    store
        .put_stream(Box::pin(&b"seeded"[..]), 6, held_put(second))
        .await
        .unwrap();
    let mut expected = vec![
        hash.to_prefixed(),
        streamed.hash.to_prefixed(),
        system.to_prefixed(),
    ];
    expected.sort();
    assert_eq!(held_by(&pool, second).await, expected);
}

#[tokio::test]
async fn holder_rows_cascade_with_the_actor_and_the_fact() {
    let pool = fresh_db().await;
    let (account, actor) = fuz_testing::seed_account_actor(&pool, "leaver").await;
    let keeper = seed_actor(&pool, "keeper").await;
    let store = PgFactStore::new(pool.clone());
    let kept = store.put(b"kept", held_put(actor)).await.unwrap();
    store.put(b"kept", held_put(keeper)).await.unwrap();
    let dropped = store.put(b"dropped", held_put(keeper)).await.unwrap();

    // Deleting the account deletes its actor, and the actor's possession with it.
    execute_sql(&pool, "DELETE FROM account WHERE id = $1", &[&account]).await;
    assert_eq!(held_by(&pool, actor).await, NONE_HELD);
    assert!(store.has(&kept).await.unwrap(), "the fact itself stays");

    // Deleting a fact drops its holder rows.
    store.delete(&dropped).await.unwrap().expect("deleted");
    assert_eq!(held_by(&pool, keeper).await, vec![kept.to_prefixed()]);
}

#[tokio::test]
async fn concurrent_puts_of_new_bytes_record_every_holder() {
    // Racing first puts of identical bytes: one inserts the fact, the others
    // dedup on its key — every actor ends up a holder, and no put fails.
    let pool = fresh_db().await;
    let mut actors = Vec::new();
    for i in 0..8 {
        actors.push(seed_actor(&pool, &format!("racer{i}")).await);
    }
    let facts_dir = tempfile::tempdir().unwrap();
    for round in 0..5u8 {
        let body = format!("raced bytes {round} {}", "x".repeat(64)).into_bytes();
        let puts = actors.iter().map(|&actor| {
            let store = disk_store(pool.clone(), facts_dir.path()).with_threshold(16);
            let body = body.clone();
            tokio::spawn(async move { store.put(&body, held_put(actor)).await })
        });
        let hashes: Vec<_> = futures::future::join_all(puts)
            .await
            .into_iter()
            .map(|r| r.unwrap().expect("put"))
            .collect();
        assert!(hashes.windows(2).all(|w| w[0] == w[1]));
        for &actor in &actors {
            assert!(
                held_by(&pool, actor)
                    .await
                    .contains(&hashes[0].to_prefixed())
            );
        }
    }
}
