//! Possession-gated cell ref admission — the gate `cell_create`,
//! `cell_update`, and `cell_clone` run on the fact refs their `data`
//! introduces, the `fact` rows it locks, and the one `fact_holder` read it
//! makes.
//!
//! `fact_holder` belongs to `fuz_fact`'s migration chain, which writes it on
//! every put that names a holder. The probe, the lock, and the possession read
//! are `fuz_fact`'s public queries (`query_fact_holder_table_exists`,
//! `query_fact_lock_key_share`, `query_fact_holder_unheld`), shared with an
//! app's own typed references to facts; this module is the cell-specific
//! gate over them.

use fuz_auth::{ROLE_ADMIN, RequestActorContext};
use fuz_cell::cell_queries::extract_refs;
use fuz_fact::{
    query_fact_holder_table_exists, query_fact_holder_unheld, query_fact_lock_key_share,
};
use fuz_http::JsonrpcError;
use serde_json::Value;

use crate::cell_action_specs::ERROR_CELL_REF_NOT_HELD;

/// Refuse a write whose `data` introduces a fact ref the caller does not hold
/// — **possession-gated ref admission**, the gate that keeps a known hash from
/// being a read capability.
///
/// Fact serving admits a read of `hash` through any cell the reader can view
/// whose `refs` carry it, and refs derive from `data` alone. Without this gate
/// anyone who can write a cell could name any hash they had seen (in a URL, a
/// header, an audit row) and serve its bytes through their own cell — to the
/// world, if the cell is public — and read a fact's existence off the serve
/// answer. So a write by anyone but a global admin may introduce only refs to
/// facts its acting actor **holds**: a `fact_holder` row, recorded on every put
/// that names the actor, identical bytes put by a second actor included.
///
/// `new_refs = extract_refs(data) \ base`, where `base` is what the write
/// already carries — `None` on `cell_create`, the cell's current refs on
/// `cell_update`, the source row's refs on each row `cell_clone` writes — so
/// keeping refs someone else introduced, or cloning a viewable cell's refs, is
/// admitted (the bytes were already readable through that cell). The check
/// runs on the write's transaction, only when `new_refs` is non-empty — a
/// table probe, the lock below, then one holder lookup for every new ref at
/// once — and answers from holder rows only: an unheld hash reads the same
/// whether or not a fact is stored under it. A global admin is not gated, but
/// takes the lock.
///
/// A database without the fact chain (a consumer that mounts the cell verbs
/// but no fact store) has no holders, so every new ref from anyone but a global
/// admin is refused there too — checked first, since naming a missing table
/// would abort the transaction.
///
/// # The lock the orphan sweep meets
///
/// Each new ref's `fact` row, where one exists, is taken `FOR KEY SHARE` in
/// hash order before possession is read, and held to the write's commit. The
/// admin orphan sweep (`fuz_fact::query_orphan_facts_delete`) takes its
/// candidates `FOR UPDATE SKIP LOCKED` and rechecks references after, so a
/// write that locks a fact first keeps it (the sweep skips it, or reads the
/// committed ref), and a write that reaches a fact the sweep holds waits, then
/// reads possession in a fresh statement: the delete cascaded the holder rows
/// away, and the ref is refused. Without the lock, a write could admit a ref
/// to a fact the sweep was deleting and commit it after. The lock is the
/// weakest that conflicts with the delete, so writes naming one fact don't
/// wait on each other. A ref the write already carried isn't locked: on
/// `cell_update` the cell's own committed row keeps the fact referenced, and
/// on `cell_clone`, which reads its source unlocked, a ref the source drops and
/// the sweep deletes mid-clone is left open.
///
/// Runs as the last gate before the row is written: after the 404 masks, the
/// per-kind validator, and the create authorizer.
pub async fn require_new_refs_held<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    base: Option<&[String]>,
    data: &Value,
) -> Result<(), JsonrpcError> {
    let Some(refs) = extract_refs(data) else {
        return Ok(());
    };
    let base = base.unwrap_or_default();
    let new_refs: Vec<String> = refs.into_iter().filter(|r| !base.contains(r)).collect();
    if new_refs.is_empty() {
        return Ok(());
    }
    let is_admin = auth.has_scoped_role(ROLE_ADMIN, None);
    let fact_chain_present = query_fact_holder_table_exists(client)
        .await
        .map_err(|e| fuz_http::internal_error_with_source("fact_holder probe failed", &e))?;
    if !fact_chain_present {
        return if is_admin { Ok(()) } else { Err(not_held()) };
    }
    query_fact_lock_key_share(client, &new_refs)
        .await
        .map_err(|e| fuz_http::internal_error_with_source("fact lock failed", &e))?;
    if is_admin {
        return Ok(());
    }
    let unheld = query_fact_holder_unheld(client, auth.actor.id, &new_refs)
        .await
        .map_err(|e| fuz_http::internal_error_with_source("fact_holder query failed", &e))?;
    if !unheld.is_empty() {
        return Err(not_held());
    }
    Ok(())
}

fn not_held() -> JsonrpcError {
    fuz_http::forbidden(
        "cell data references a fact the caller does not hold",
        Some(ERROR_CELL_REF_NOT_HELD),
    )
}
