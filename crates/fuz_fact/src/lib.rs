//! `fuz_fact` — the content-addressed byte store for the fuz spine.
//!
//! The storage half of the fact layer: the `fuz_facts` migration namespace
//! (`fact` / `fact_ref` / `memo` / `fact_holder`), the [`FactStore`] trait +
//! the PG-backed [`PgFactStore`], the mechanical `fact_queries`, and the
//! `<shard>/<rest>` disk CAS. Twin of the canonical TS `db/fact_store.ts` +
//! `db/fact_queries.ts` (bounded-memory [`PgFactStore::put_stream`] included),
//! plus a streaming read, [`FactStore::open`], the TS store doesn't have.
//!
//! ## Layering — a pure content-addressed primitive
//!
//! `fuz_fact` is **un-authz'd storage with zero HTTP, zero cell knowledge**
//! (a fact store is not an access-control system). Its only workspace-member
//! normal deps are `fuz_db` / `fuz_crypto` / `fuz_sys` — it **must not** depend on
//! `{axum, fuz_http, fuz_cell, fuz_auth, fuz_actions}`, so it *cannot* build
//! an HTTP response. That barrier is a gated fact — the per-crate
//! layering rule in `fuz_audit`, enforced by `cargo xtask check-release`. (The
//! orphan queries reference the `cell` *table* in SQL strings, never the
//! `fuz_cell` *crate*, and `fact_holder` FKs into the auth schema's `actor`
//! *table*, never the `fuz_auth` *crate*, so the rule holds.)
//!
//! ## Typed references and possession
//!
//! A fact is kept alive by a cell's `refs`, a deleted cell's included, or by a
//! row of any [`FactReferenceColumn`] the app passes the orphan queries — its
//! own typed references, each a foreign key to `fact(hash)`. A write that
//! introduces a reference to a fact checks the acting actor holds it: it locks
//! the fact ([`query_fact_lock_key_share`], the lock the orphan sweep meets),
//! then reads possession ([`query_fact_holder_unheld`]). Cell ref admission in
//! `fuz_cell_actions` is that check for cells; an app's typed reference runs
//! the same two queries.
//!
//! ## Hashing
//!
//! Fact addresses are [`fuz_crypto::ContentHash`] (blake3) — the workspace's
//! single hashing home. There is no parallel `FactHash` type; the
//! `blake3:<hex64>` wire/storage form is `ContentHash::to_prefixed`, read back
//! with `ContentHash::parse_fact_hash`. A disk-backed fact's file is
//! `file:<shard>/<rest>` over the same lowercase hex, and a reader checks the
//! URL names the row's own hash ([`ParsedFileFactUrl::addresses`]) before it
//! touches the file.
//!
//! ## The facts dir at boot
//!
//! A server settles its disk root before it serves, so that a root the store
//! can't write to fails the boot and not an upload: [`create_facts_dir`] makes
//! it and checks it, and [`probe_facts_dir`] checks one the server leaves to the
//! first write to make. Each returns the I/O error, which the server maps into
//! its own startup error with the path and the variable that names it.
//!
//! ## Orphan-fact sweep
//!
//! [`query_orphan_facts_delete`] deletes, on the caller's transaction, the
//! `fact` rows nothing references. Once that commits, the caller passes the
//! rows it returned to [`unlink_deleted_fact_files`], which removes their disk
//! files, except where the same bytes were put again since.
//!
//! ## Orphan-temp sweep
//!
//! The streaming disk CAS leaves a `.tmp/*` orphan when the process dies
//! mid-put or the put's future is dropped (a put that fails unlinks its own
//! temp). [`sweep_orphan_temps`] is the reaper and
//! [`spawn_orphan_temp_sweeper`] its schedule — a sweep at startup, then one
//! per [`ORPHAN_TEMP_SWEEP_INTERVAL`], until the shutdown token is cancelled. A
//! library has no startup of its own, so **every long-running consumer of the
//! disk CAS** (a `PgFactStore` built `with_disk_root`) spawns the sweeper
//! over that root beside its server and joins it on shutdown.

pub mod disk;
pub mod error;
pub mod fact_holder_queries;
pub mod fact_queries;
pub mod fact_store;
pub mod migrations;

pub use disk::{
    FACT_EMBEDDED_THRESHOLD_DEFAULT, FACT_TMP_DIRNAME, ORPHAN_TEMP_MAX_AGE,
    ORPHAN_TEMP_SWEEP_INTERVAL, ParsedFileFactUrl, create_facts_dir, fact_disk_join,
    fact_disk_path, mint_file_fact_url, parse_file_fact_url, probe_facts_dir,
    spawn_orphan_temp_sweeper, sweep_orphan_temps, write_fact_atomic,
};
pub use error::FactError;
pub use fact_holder_queries::{
    FACT_HOLDER_COLUMNS, query_fact_holder_table_exists, query_fact_holder_unheld,
    query_put_fact_holder,
};
pub use fact_queries::{
    FACT_STORE_TABLES, FactDeleted, FactMetaRow, FactReferenceColumn, FactRow, OrphanFact,
    OrphanFactSample, OrphanFactsFindResult, PutFactInput, query_delete_fact,
    query_fact_lock_key_share, query_get_fact, query_get_fact_meta, query_get_fact_refs,
    query_has_fact, query_orphan_facts_delete, query_orphan_facts_find, query_put_fact,
    query_put_fact_refs, unlink_deleted_fact_files,
};
pub use fact_store::{FactContent, FactMeta, FactStore, PgFactStore, PutOptions, PutStreamOutcome};
pub use migrations::{
    FACT_COLUMN_PROJECTIONS, FACT_DROP_TABLES, FACT_MIGRATIONS, FACT_MIGRATIONS_NAMESPACE,
};
