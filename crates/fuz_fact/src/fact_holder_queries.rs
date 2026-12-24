//! Raw queries against `fact_holder` — the possession record.
//!
//! A `fact_holder` row says an actor has put a fact's bytes. The store writes
//! one on every put that names a holder ([`crate::PutOptions::holder`]),
//! deduplicated puts included: identical bytes put again by a second actor
//! make that actor a holder too. A write that introduces a reference to a
//! fact reads it back through [`query_fact_holder_unheld`] — a write by anyone
//! but a global admin may introduce a reference only to a fact the acting
//! actor holds — after taking the fact's lock
//! ([`crate::query_fact_lock_key_share`]): cell ref admission
//! (`fuz_cell_actions`) for cell refs, and an app's own typed references the
//! same way.
//!
//! Same discipline as [`crate::fact_queries`]: a `GenericClient` first (the
//! caller owns the transaction), no audit side effects, idempotent writes.

use deadpool_postgres::GenericClient;
use fuz_crypto::ContentHash;
use uuid::Uuid;

use crate::error::FactError;

/// The `fact_holder` table's columns.
///
/// Twin of `fuz_app`'s `FACT_HOLDER_COLUMNS` (same names, same order). The
/// PG-gated `columns` integration test asserts this names every live column.
/// No query reads whole rows — admission reads hashes only — so the const is
/// the drift guard's anchor rather than a projection source.
pub const FACT_HOLDER_COLUMNS: [&str; 3] = ["actor_id", "hash", "created_at"];

/// Record `actor_id` as a holder of `hash`, or refresh the row's `created_at`
/// when it already holds it. The `fact` row must already exist (FK).
///
/// `created_at` is the holder's most recent put, which the orphan sweep reads
/// as the fact's grace window: a re-put keeps an old orphan out of any
/// sweep whose window covers the put.
///
/// # Errors
///
/// [`FactError::Db`] on query failure, including an unknown actor or fact.
pub async fn query_put_fact_holder<C: GenericClient + ?Sized>(
    client: &C,
    actor_id: Uuid,
    hash: &ContentHash,
) -> Result<(), FactError> {
    let hash = hash.to_prefixed();
    client
        .execute(
            "INSERT INTO fact_holder (actor_id, hash) VALUES ($1, $2) \
             ON CONFLICT (actor_id, hash) DO UPDATE SET created_at = NOW()",
            &[&actor_id, &hash],
        )
        .await?;
    Ok(())
}

/// Whether the `fact_holder` table exists — `false` on a database that mounts
/// the cell verbs without the fact chain.
///
/// Probed before [`query_fact_holder_unheld`] (and the fact lock) by a caller
/// that can run without the chain, since naming a missing table would abort
/// its transaction. Reads `to_regclass`, so it takes no lock. Twin of
/// `fuz_app`'s `query_fact_holder_table_exists`.
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_fact_holder_table_exists<C: GenericClient + ?Sized>(
    client: &C,
) -> Result<bool, FactError> {
    let row = client
        .query_one("SELECT to_regclass('fact_holder') IS NOT NULL", &[])
        .await?;
    Ok(row.get(0))
}

/// The subset of `hashes` that `actor_id` does **not** hold, in input order.
///
/// Answered from `fact_holder` alone: a hash with no stored fact and a stored
/// fact the actor never put read the same, so a refusal built on it says
/// nothing about whether a fact exists. Hashes are the stored strings,
/// compared as text. Takes no lock of its own; a caller deciding a write on
/// it first locks the facts with [`crate::query_fact_lock_key_share`], so a
/// sweep deleting one of them is waited out and its cascaded holder rows read
/// as gone. The caller has checked the table exists.
///
/// # Errors
///
/// [`FactError::Db`] on query failure.
pub async fn query_fact_holder_unheld<C: GenericClient + ?Sized>(
    client: &C,
    actor_id: Uuid,
    hashes: &[String],
) -> Result<Vec<String>, FactError> {
    let rows = client
        .query(
            "SELECT h.hash FROM unnest($2::text[]) WITH ORDINALITY AS h(hash, ord) \
             WHERE NOT EXISTS ( \
               SELECT 1 FROM fact_holder fh WHERE fh.actor_id = $1 AND fh.hash = h.hash \
             ) \
             ORDER BY h.ord",
            &[&actor_id, &hashes],
        )
        .await?;
    Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
}
