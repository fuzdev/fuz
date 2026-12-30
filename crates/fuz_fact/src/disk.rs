//! Disk CAS byte path: the `<shard>/<rest>` layout, atomic + streaming writes,
//! and the orphan-temp sweep.
//!
//! One layout: a fact's `blake3:<hex64>` address splits into a 2-hex shard
//! dir + the 62-hex remainder as the file name —
//! `<facts_dir>/<2-hex>/<62-hex>`, URL `file:<shard>/<rest>`.
//! [`fact_disk_path`] is the single source of truth, so the buffered write,
//! the streaming spill, and the readers can't drift.
//!
//! Nothing here touches the DB — [`crate::fact_store::PgFactStore`] inserts the
//! `fact` row after the bytes land. The byte path is therefore testable without
//! a live Postgres.
//!
//! A server settles its facts dir before it serves: [`create_facts_dir`] makes
//! the dir and checks that it can be written, [`probe_facts_dir`] only checks.
//!
//! ## fsync posture
//!
//! Both write paths ([`write_fact_atomic`] and `SpillFile::commit`) flush and
//! `sync_all` the file's **data** before the rename makes it the canonical CAS
//! body (`finish_temp`, whose flush is what reports a failed last write), then
//! deliberately **waive the parent-dir fsync** (per the workspace CAS
//! convention). The data sync matters because the serving path
//! ([`crate::fact_store::FactStore::open`] + `fuz_fact_serving`) streams the
//! hash-named file *without re-hashing* — so write-time durability, not a
//! read-time verify, is what guards served bytes against a torn write. The
//! parent-dir fsync is skipped because the dirent is regenerable: a lost rename
//! after a crash just means the fact is absent until a re-put of the same
//! content re-creates it (content addressing makes that a no-op-or-heal, never a
//! corruption). The buffered `get` path *does* re-hash external bytes, so it
//! tolerates a torn write independently.

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use fuz_crypto::{ContentHash, HashAlgo, Hasher};
use fuz_sys::fs::is_storage_full;
use fuz_sys::periodic::spawn_periodic;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::FactError;

/// Chunk size for the streaming put read loop. Peak memory for a disk-backed
/// upload is bounded by this (plus the embedded buffer until spill), not the
/// artifact size — the point of streaming.
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Age after which an orphaned `.tmp/*` file is swept by [`sweep_orphan_temps`].
///
/// Temps live only for one in-flight upload; anything older is from an upload
/// that never finished. A put that fails unlinks its own temp (see
/// `SpillFile`); a process crash or a put whose future is dropped, by a request
/// deadline say, leaves one.
pub const ORPHAN_TEMP_MAX_AGE: Duration = Duration::from_secs(3600);

/// Interval for the periodic orphan-temp sweep on a long-running server.
pub const ORPHAN_TEMP_SWEEP_INTERVAL: Duration = Duration::from_secs(3600);

/// Default embedded-vs-external cutoff (1 MiB).
///
/// Matches the canonical TS `FACT_EMBEDDED_THRESHOLD_DEFAULT`. Consumers tune
/// it per workload (e.g. 16 KiB for a server whose facts are mostly small) via
/// [`crate::fact_store::PgFactStore::with_threshold`].
pub const FACT_EMBEDDED_THRESHOLD_DEFAULT: usize = 1024 * 1024;

/// Subdirectory under the facts dir for in-flight atomic temp files.
pub const FACT_TMP_DIRNAME: &str = ".tmp";

/// The `<shard>/<rest>` split of a fact's bare-hex content address — the
/// single source of truth for the on-disk layout.
///
/// `shard` is the first 2 hex chars; `rest` is the remaining 62. The disk path
/// is `<facts_dir>/<shard>/<rest>`; the stored `external_url` is
/// `file:<shard>/<rest>`. Returns `None` for a hash that isn't BLAKE3 — one
/// should never reach the store, and a SHA-256 digest has the same hex length,
/// so the algorithm is what is checked.
#[must_use]
pub fn fact_disk_path(hash: &ContentHash) -> Option<(String, String)> {
    if hash.algo() != HashAlgo::Blake3 {
        return None;
    }
    let hex = hash.to_hex();
    Some((hex[..2].to_owned(), hex[2..].to_owned()))
}

/// A parsed `file:<shard>/<rest>` external URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFileFactUrl {
    /// 2-hex shard directory.
    pub shard: String,
    /// 62-hex remainder (the file name).
    pub rest: String,
}

impl ParsedFileFactUrl {
    /// Whether this URL is the disk address of `hash` — `shard` + `rest` is
    /// its hex.
    ///
    /// The binding a reader checks before it serves the file as `hash`'s
    /// bytes: a row whose `external_url` names another fact's file would
    /// otherwise serve those bytes under this hash, past this hash's admission.
    #[must_use]
    pub fn addresses(&self, hash: &ContentHash) -> bool {
        fact_disk_path(hash).is_some_and(|(shard, rest)| shard == self.shard && rest == self.rest)
    }
}

/// Build the facts-dir-relative URL for a fact. Stored as-is in
/// `fact.external_url`; readers resolve it against the configured facts dir.
///
/// Returns `None` for a non-blake3 hash (see [`fact_disk_path`]).
#[must_use]
pub fn mint_file_fact_url(hash: &ContentHash) -> Option<String> {
    let (shard, rest) = fact_disk_path(hash)?;
    Some(format!("file:{shard}/{rest}"))
}

/// Parse a `file:<shard>/<rest>` URL.
///
/// Returns `None` for any non-matching shape — the strict
/// `^file:[0-9a-f]{2}/[0-9a-f]{62}$` form is the defense-in-depth control that
/// keeps a malformed/injected `external_url` from addressing an arbitrary path
/// (no `..`, no absolute paths, lowercase hex only — the form
/// [`mint_file_fact_url`] writes, and the TS twin's `file_fact_url.ts`
/// grammar). The shape says nothing about *which* fact the file holds; a
/// reader checks that with [`ParsedFileFactUrl::addresses`].
#[must_use]
pub fn parse_file_fact_url(url: &str) -> Option<ParsedFileFactUrl> {
    let is_lower_hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let body = url.strip_prefix("file:")?;
    let (shard, rest) = body.split_once('/')?;
    let shard_ok = shard.len() == 2 && is_lower_hex(shard);
    let rest_ok = rest.len() == 62 && is_lower_hex(rest);
    if !shard_ok || !rest_ok {
        return None;
    }
    Some(ParsedFileFactUrl {
        shard: shard.to_owned(),
        rest: rest.to_owned(),
    })
}

/// Resolve a parsed `file:<shard>/<rest>` URL against a facts dir.
#[must_use]
pub fn fact_disk_join(facts_dir: &Path, parsed: &ParsedFileFactUrl) -> PathBuf {
    facts_dir.join(&parsed.shard).join(&parsed.rest)
}

/// Map a disk I/O error to a [`FactError`], distinguishing disk-full.
///
/// A full volume (ENOSPC) and a used-up quota (EDQUOT) become
/// [`FactError::StorageFull`] — a non-retryable "server out of space" a consumer
/// answers `507`, not a generic `500`. Either can surface at the write *or* at
/// the flush/`sync_all`/`rename`, so every disk-write boundary maps through here.
///
/// Logs the full disk at `error` with its cause: [`FactError::StorageFull`]
/// carries no io error, so a handler that answers it has nothing to log.
/// [`FactError::Io`] keeps its cause, and logging it is the caller's.
pub(crate) fn io_to_fact_err(e: std::io::Error) -> FactError {
    if is_storage_full(&e) {
        tracing::error!(
            error = %fuz_sys::cli::format_error_chain(&e),
            "fact storage is full"
        );
        FactError::StorageFull
    } else {
        FactError::Io(e)
    }
}

/// Make the facts dir at `facts_dir` when it isn't there, parents included, then
/// check that the store can write in it ([`probe_facts_dir`]).
///
/// For a server's boot, so that a dir the store can't use fails there and not
/// at the first put over the embedded threshold. `mode` is the mode of each
/// directory made here, less the umask: `0o700` keeps the facts to the server's
/// user, and `0o777` leaves it to the umask. A dir that exists, or a link to
/// one, is used as it is, its mode included.
///
/// # Errors
///
/// The [`std::io::Error`] of a dir that can't be made, or
/// [`probe_facts_dir`]'s.
pub async fn create_facts_dir(facts_dir: &Path, mode: u32) -> std::io::Result<()> {
    let mut builder = tokio::fs::DirBuilder::new();
    builder.recursive(true).mode(mode);
    builder.create(facts_dir).await?;
    probe_facts_dir(facts_dir).await
}

/// Check that the store can write in the facts dir at `facts_dir`, by writing
/// and removing a one-byte file where every write starts, under
/// [`FACT_TMP_DIRNAME`].
///
/// It makes that subdirectory when it's missing, as the first write would, but
/// never the facts dir. The file's name is random, so servers that share the
/// dir can check it at once, and one that a crash leaves behind is an orphaned
/// temp like any other, [`sweep_orphan_temps`]'s to remove.
///
/// A disk with no room, or a quota that is used up, passes, logged at `error`:
/// the store still serves what it holds, and a put that needs the disk fails
/// until there is room.
///
/// # Errors
///
/// The [`std::io::Error`] that a write would meet, its message led by
/// [`FACT_TMP_DIRNAME`]. Its kind is [`NotFound`](std::io::ErrorKind::NotFound)
/// when there is no facts dir.
pub async fn probe_facts_dir(facts_dir: &Path) -> std::io::Result<()> {
    let probed = write_probe(&facts_dir.join(FACT_TMP_DIRNAME)).await;
    probe_outcome(probed)
}

/// Write and remove a file in `tmp_dir`, which is made when it's missing and its
/// parent isn't.
async fn write_probe(tmp_dir: &Path) -> std::io::Result<()> {
    if let Err(e) = tokio::fs::create_dir(tmp_dir).await {
        // a link to a directory counts, as it does for a write
        let exists = tokio::fs::metadata(tmp_dir).await.is_ok_and(|m| m.is_dir());
        if !exists {
            return Err(e);
        }
    }
    let path = tmp_dir.join(format!("{}.tmp", fuz_sys::rand::random_hex(16)));
    // `create_new` follows no link at the name
    let mut file = tokio::fs::File::create_new(&path).await?;
    // a full disk still makes an empty file, so the probe holds a byte
    let written = async {
        file.write_all(b"\n").await?;
        finish_temp(file).await
    }
    .await;
    let removed = tokio::fs::remove_file(&path).await;
    written.and(removed)
}

/// [`probe_facts_dir`]'s answer: a volume with no room is logged and passes,
/// and any other error says where it was met.
fn probe_outcome(probed: std::io::Result<()>) -> std::io::Result<()> {
    let Err(e) = probed else { return Ok(()) };
    if is_storage_full(&e) {
        tracing::error!(
            error = %fuz_sys::cli::format_error_chain(&e),
            "fact storage is full"
        );
        return Ok(());
    }
    Err(std::io::Error::new(
        e.kind(),
        format!("{FACT_TMP_DIRNAME}: {e}"),
    ))
}

/// Flush, fsync and close a written temp, so the rename that follows publishes
/// a whole file.
///
/// The serving path streams the CAS file without re-hashing, so its bytes must
/// be complete and durable before the rename (the module-level §fsync posture).
/// tokio's `File` runs each write behind the call and reports it at the next
/// write or flush: `sync_all` waits for the last one but keeps its error, so
/// without the flush a disk that fills on that write goes unreported. A flush
/// that succeeds also means every byte was written, since the write behind the
/// call is itself a `write_all`.
async fn finish_temp(mut file: tokio::fs::File) -> std::io::Result<()> {
    file.flush().await?;
    file.sync_all().await
}

/// Atomic disk write — temp + rename.
///
/// Lands the content at `<facts_dir>/<shard>/<rest>` and returns the
/// `file:<shard>/<rest>` URL for the `fact.external_url` column. The buffered
/// counterpart to the streaming `SpillFile` path (used by
/// `PgFactStore::put` for an oversized in-memory body).
///
/// # Errors
///
/// [`FactError::Io`] (or [`FactError::StorageFull`] on ENOSPC or EDQUOT) from
/// any file operation, or [`FactError::Internal`] for a non-blake3 hash.
pub async fn write_fact_atomic(
    facts_dir: &Path,
    hash: &ContentHash,
    bytes: &[u8],
) -> Result<String, FactError> {
    let (shard, rest) = fact_disk_path(hash).ok_or_else(|| {
        FactError::Internal(format!("non-blake3 fact hash: {}", hash.to_prefixed()))
    })?;
    let shard_dir = facts_dir.join(&shard);
    let tmp_dir = facts_dir.join(FACT_TMP_DIRNAME);
    let final_path = shard_dir.join(&rest);

    tokio::fs::create_dir_all(&shard_dir)
        .await
        .map_err(io_to_fact_err)?;
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(io_to_fact_err)?;

    let tmp_path = tmp_dir.join(format!("{}.tmp", fuz_sys::rand::random_hex(16)));

    let write_result = async {
        let mut file = tokio::fs::File::create(&tmp_path).await?;
        file.write_all(bytes).await?;
        finish_temp(file).await?;
        tokio::fs::rename(&tmp_path, &final_path).await
    }
    .await;

    if write_result.is_err() {
        // Best-effort cleanup of the orphaned temp; the surrounding write
        // already errored, so propagate that, not the unlink result.
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }
    write_result.map_err(io_to_fact_err)?;

    Ok(format!("file:{shard}/{rest}"))
}

/// Where a streamed body landed — see [`StreamedFact`].
#[derive(Debug)]
pub(crate) enum StreamPlacement {
    /// Under the embedded threshold: the bytes are in memory, bound for the
    /// `fact.bytes` column.
    Embedded(Vec<u8>),
    /// Over the threshold: the bytes are already at `<facts_dir>/<shard>/<rest>`
    /// (committed by [`SpillFile::commit`]); the row carries the `file:` URL.
    Disk,
}

/// Byte-path result of a streaming put, minus the DB row insert.
#[derive(Debug)]
pub(crate) struct StreamedFact {
    pub hash: ContentHash,
    pub size: i64,
    pub placement: StreamPlacement,
}

/// Stream `reader` to storage with bounded memory.
///
/// Hashes incrementally (blake3, plus a byte counter), buffers in
/// memory until the bytes cross `embedded_threshold`, then spills through a
/// temp file and atomically renames it over the disk CAS path.
/// Enforces `max_bytes` mid-stream (exceed unlinks the temp and returns
/// [`FactError::PayloadTooLarge`]). Does **not** touch the DB.
///
/// A body over the threshold with `facts_dir == None` is a
/// [`FactError::PayloadTooLarge`] (matches the buffered `put`).
pub(crate) async fn stream_to_storage(
    mut reader: Pin<Box<dyn tokio::io::AsyncRead + Send + '_>>,
    max_bytes: usize,
    facts_dir: Option<&Path>,
    embedded_threshold: usize,
) -> Result<StreamedFact, FactError> {
    let mut blake = Hasher::new(HashAlgo::Blake3);
    let mut total: usize = 0;
    let mut buffer: Vec<u8> = Vec::new();
    let mut spill: Option<SpillFile> = None;
    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];

    loop {
        let n = match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                if let Some(s) = spill {
                    s.discard().await;
                }
                return Err(FactError::Io(e));
            }
        };
        let bytes = &chunk[..n];
        total = total.saturating_add(n);
        if total > max_bytes {
            if let Some(s) = spill {
                s.discard().await;
            }
            return Err(FactError::PayloadTooLarge);
        }
        blake.update(bytes);
        if let Some(s) = spill.as_mut() {
            if let Err(e) = s.write(bytes).await {
                if let Some(s) = spill {
                    s.discard().await;
                }
                return Err(e);
            }
        } else {
            buffer.extend_from_slice(bytes);
            if buffer.len() > embedded_threshold {
                let Some(facts_dir) = facts_dir else {
                    return Err(FactError::PayloadTooLarge);
                };
                let mut s = SpillFile::create(facts_dir).await?;
                if let Err(e) = s.write(&buffer).await {
                    s.discard().await;
                    return Err(e);
                }
                buffer = Vec::new();
                spill = Some(s);
            }
        }
    }

    let hash = blake.finalize();
    let size = i64::try_from(total).map_err(|_| FactError::PayloadTooLarge)?;

    let placement = if let Some(s) = spill {
        let Some(facts_dir) = facts_dir else {
            return Err(FactError::Internal("spill file without facts_dir".into()));
        };
        s.commit(facts_dir, &hash).await?;
        StreamPlacement::Disk
    } else {
        StreamPlacement::Embedded(buffer)
    };

    Ok(StreamedFact {
        hash,
        size,
        placement,
    })
}

/// In-flight temp file for a streamed disk-backed fact.
///
/// A randomly-named file under `<facts_dir>/.tmp` that the streaming put writes
/// through, then [`SpillFile::commit`]s into `<shard>/<rest>` once the final
/// hash is known. [`SpillFile::discard`] removes the temp on abort; `commit`
/// removes it on a failed commit. A process crash, or dropping the put's
/// future, leaves the temp for [`sweep_orphan_temps`].
#[derive(Debug)]
struct SpillFile {
    tmp_path: PathBuf,
    file: tokio::fs::File,
}

impl SpillFile {
    async fn create(facts_dir: &Path) -> Result<Self, FactError> {
        let tmp_dir = facts_dir.join(FACT_TMP_DIRNAME);
        tokio::fs::create_dir_all(&tmp_dir)
            .await
            .map_err(io_to_fact_err)?;
        let tmp_path = tmp_dir.join(format!("{}.tmp", fuz_sys::rand::random_hex(16)));
        let file = tokio::fs::File::create(&tmp_path)
            .await
            .map_err(io_to_fact_err)?;
        Ok(Self { tmp_path, file })
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), FactError> {
        // The most likely ENOSPC site — bytes filling the disk — so map it to
        // `StorageFull` rather than a generic `Io`.
        self.file.write_all(bytes).await.map_err(io_to_fact_err)?;
        Ok(())
    }

    /// Flush, fsync and atomically rename the temp into `<facts_dir>/<shard>/<rest>`.
    /// The rename replaces any file already at that path: the temp's bytes were
    /// hashed on the way in, so a repeat put heals a corrupt CAS file and is
    /// otherwise a no-op. On **any** failure the temp is unlinked before
    /// returning.
    async fn commit(self, facts_dir: &Path, hash: &ContentHash) -> Result<(), FactError> {
        let Self { tmp_path, file } = self;
        let outcome = Self::rename_into_cas(file, &tmp_path, facts_dir, hash).await;
        if outcome.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        outcome
    }

    async fn rename_into_cas(
        file: tokio::fs::File,
        tmp_path: &Path,
        facts_dir: &Path,
        hash: &ContentHash,
    ) -> Result<(), FactError> {
        // the last `write_all`'s ENOSPC surfaces here, so map disk-full too
        finish_temp(file).await.map_err(io_to_fact_err)?;
        let (shard, rest) = fact_disk_path(hash).ok_or_else(|| {
            FactError::Internal(format!("non-blake3 fact hash: {}", hash.to_prefixed()))
        })?;
        let shard_dir = facts_dir.join(&shard);
        let final_path = shard_dir.join(&rest);
        tokio::fs::create_dir_all(&shard_dir)
            .await
            .map_err(io_to_fact_err)?;
        tokio::fs::rename(tmp_path, &final_path)
            .await
            .map_err(io_to_fact_err)?;
        Ok(())
    }

    async fn discard(self) {
        drop(self.file);
        let _ = tokio::fs::remove_file(&self.tmp_path).await;
    }
}

/// Remove orphaned streaming-upload temp files under `<facts_dir>/.tmp` older
/// than `max_age`, returning the count removed.
///
/// Best-effort and non-fatal: a missing `.tmp` dir or unreadable entry is
/// skipped (the sweep must never take the server down). A put that fails
/// removes its own temp; this reaps what a process crash or a dropped put left.
/// A consumer runs it on startup and periodically through
/// [`spawn_orphan_temp_sweeper`].
pub async fn sweep_orphan_temps(facts_dir: &Path, max_age: Duration) -> usize {
    let tmp_dir = facts_dir.join(FACT_TMP_DIRNAME);
    let Ok(mut entries) = tokio::fs::read_dir(&tmp_dir).await else {
        return 0; // no `.tmp` dir yet → nothing to sweep
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Ok(metadata) = entry.metadata().await else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if let Ok(age) = now.duration_since(modified)
            && age > max_age
            && tokio::fs::remove_file(entry.path()).await.is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Spawn the orphan-temp sweeper over the disk CAS at `facts_dir`, which runs
/// until `shutdown` is cancelled: a [`sweep_orphan_temps`] pass now, then one
/// every [`ORPHAN_TEMP_SWEEP_INTERVAL`].
///
/// The crash backstop a long-running consumer of the disk CAS runs beside its
/// server. The startup sweep covers a restart after a crash; every sweep
/// spares anything younger than [`ORPHAN_TEMP_MAX_AGE`], so it is safe beside
/// in-flight uploads. A sweep that removed something logs the count at
/// `info`.
///
/// Runs on [`spawn_periodic`]. Shutdown drops a sweep in progress, which
/// leaves the remaining orphans for the next start. The handle resolves once
/// the sweeper has stopped; a consumer cancels its shutdown token and awaits
/// it after its server drains.
///
/// # Panics
///
/// When called outside a tokio runtime.
pub fn spawn_orphan_temp_sweeper(
    facts_dir: PathBuf,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    spawn_periodic(
        "orphan temp sweep",
        ORPHAN_TEMP_SWEEP_INTERVAL,
        shutdown,
        move || {
            let facts_dir = facts_dir.clone();
            async move {
                let removed = sweep_orphan_temps(&facts_dir, ORPHAN_TEMP_MAX_AGE).await;
                if removed > 0 {
                    tracing::info!(removed, "swept orphaned fact-store temp files");
                }
                // the sweep skips what it can't read and never fails the loop
                Ok::<(), Infallible>(())
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use fuz_testing::{LogCapture, TestDir};

    use super::*;

    fn tempfile_root() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fuz_fact_disk_test_{}",
            fuz_sys::rand::random_hex(8)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn boxed_reader(data: &[u8]) -> Pin<Box<dyn tokio::io::AsyncRead + Send + '_>> {
        Box::pin(data)
    }

    fn count_dir(p: &Path) -> usize {
        std::fs::read_dir(p).map_or(0, Iterator::count)
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Each directory made gets the caller's mode, and one that is there keeps
    /// its own. The check leaves only `.tmp` behind.
    #[tokio::test]
    async fn create_facts_dir_makes_the_root_and_leaves_one_that_exists() {
        let scratch = TestDir::new("fuz_fact_create_facts_dir");
        let root = scratch.path().join("data/facts");
        create_facts_dir(&root, 0o700).await.unwrap();
        assert_eq!(mode_of(&root), 0o700);
        assert_eq!(mode_of(&scratch.path().join("data")), 0o700);
        assert_eq!(count_dir(&root), 1);
        assert_eq!(count_dir(&root.join(FACT_TMP_DIRNAME)), 0);

        set_mode(&root, 0o750);
        create_facts_dir(&root, 0o700).await.unwrap();
        assert_eq!(mode_of(&root), 0o750);
    }

    /// A missing facts dir is `NotFound` and stays missing, so a server can
    /// leave it to the first write.
    #[tokio::test]
    async fn probe_facts_dir_reports_a_missing_root_and_makes_none() {
        let scratch = TestDir::new("fuz_fact_probe_missing");
        let root = scratch.path().join("facts");
        let error = probe_facts_dir(&root).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert!(!root.exists());
    }

    /// The check refuses what a write couldn't use, naming `.tmp`, and passes
    /// what it could: a read-only root whose `.tmp` is there and writable, and
    /// a `.tmp` that links to a directory.
    #[tokio::test]
    async fn probe_facts_dir_answers_as_a_write_would() {
        let scratch = TestDir::new("fuz_fact_probe_answers");
        let root = |name: &str| {
            let root = scratch.path().join(name);
            std::fs::create_dir(&root).unwrap();
            root
        };
        let elsewhere = root("elsewhere");

        let read_only = root("read_only");
        set_mode(&read_only, 0o555);
        let read_only_tmp = root("read_only_tmp");
        std::fs::create_dir(read_only_tmp.join(FACT_TMP_DIRNAME)).unwrap();
        set_mode(&read_only_tmp.join(FACT_TMP_DIRNAME), 0o555);
        let file_tmp = root("file_tmp");
        std::fs::write(file_tmp.join(FACT_TMP_DIRNAME), "").unwrap();
        let dangling_tmp = root("dangling_tmp");
        symlink(
            scratch.path().join("absent"),
            dangling_tmp.join(FACT_TMP_DIRNAME),
        )
        .unwrap();
        for (root, kind) in [
            (&read_only, ErrorKind::PermissionDenied),
            (&read_only_tmp, ErrorKind::PermissionDenied),
            (&file_tmp, ErrorKind::AlreadyExists),
            (&dangling_tmp, ErrorKind::AlreadyExists),
        ] {
            let error = probe_facts_dir(root).await.unwrap_err();
            assert_eq!(error.kind(), kind, "{}: {error}", root.display());
            assert!(error.to_string().starts_with(".tmp: "), "{error}");
            let written = write_fact_atomic(root, &ContentHash::blake3(b"x"), b"x").await;
            assert!(written.is_err(), "{}: a write fails too", root.display());
        }
        assert!(!scratch.path().join("absent").exists());

        let writable_tmp = root("writable_tmp");
        std::fs::create_dir(writable_tmp.join(FACT_TMP_DIRNAME)).unwrap();
        set_mode(&writable_tmp, 0o555);
        let linked_tmp = root("linked_tmp");
        symlink(&elsewhere, linked_tmp.join(FACT_TMP_DIRNAME)).unwrap();
        for root in [&writable_tmp, &linked_tmp] {
            probe_facts_dir(root).await.unwrap();
        }
        assert_eq!(count_dir(&elsewhere), 0);
    }

    /// Servers that share a facts dir check it at once, over what a crash left
    /// in it, which stays for the sweep.
    #[tokio::test]
    async fn checks_run_at_once_and_over_a_crash_leftover() {
        let scratch = TestDir::new("fuz_fact_probe_shared");
        let root = scratch.path().join("facts");
        let tmp = root.join(FACT_TMP_DIRNAME);
        let checks = (0..16).map(|_| create_facts_dir(&root, 0o700));
        for checked in futures::future::join_all(checks).await {
            checked.unwrap();
        }
        assert_eq!(count_dir(&tmp), 0);

        std::fs::write(tmp.join("0123456789abcdef.tmp"), "").unwrap();
        create_facts_dir(&root, 0o700).await.unwrap();
        assert_eq!(count_dir(&tmp), 1);
    }

    /// No room on the volume passes the check and is logged, since the store
    /// still reads; any other error is returned with its kind.
    #[test]
    fn probe_outcome_passes_a_full_volume() {
        for kind in [ErrorKind::StorageFull, ErrorKind::QuotaExceeded] {
            let log = LogCapture::start();
            probe_outcome(Err(std::io::Error::from(kind))).unwrap();
            let events = log.events();
            assert_eq!(events.len(), 1, "{events:#?}");
            assert_eq!(events[0].level, tracing::Level::ERROR);
            assert_eq!(events[0].message, "fact storage is full");
        }
        let log = LogCapture::start();
        let error =
            probe_outcome(Err(std::io::Error::from(ErrorKind::ReadOnlyFilesystem))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ReadOnlyFilesystem);
        assert_eq!(log.events(), []);
    }

    /// A full disk or quota is its own error, logged once with the cause: the variant
    /// carries no io error, so the log is the one place it is named. Any other
    /// io error stays the caller's to log.
    #[test]
    fn io_to_fact_err_distinguishes_and_logs_disk_full() {
        let log = LogCapture::start();
        let other = io_to_fact_err(std::io::Error::from(ErrorKind::PermissionDenied));
        assert!(matches!(other, FactError::Io(_)));
        assert_eq!(log.events(), []);
        for (kind, cause) in [
            (ErrorKind::StorageFull, "no storage space"),
            (ErrorKind::QuotaExceeded, "quota exceeded"),
        ] {
            let log = LogCapture::start();
            let full = io_to_fact_err(std::io::Error::from(kind));
            assert!(matches!(full, FactError::StorageFull));
            let events = log.events();
            assert_eq!(events.len(), 1, "{events:#?}");
            assert_eq!(events[0].level, tracing::Level::ERROR);
            assert_eq!(events[0].message, "fact storage is full");
            assert_eq!(events[0].field("error"), Some(cause), "{events:#?}");
        }
    }

    /// A spill whose disk fills logs one line, at the write that reports it:
    /// `/dev/full` answers every write ENOSPC.
    #[tokio::test]
    async fn a_spill_onto_a_full_disk_logs_once() {
        let file = tokio::fs::File::options()
            .write(true)
            .open("/dev/full")
            .await
            .unwrap();
        let mut spill = SpillFile {
            tmp_path: PathBuf::from("/dev/null/no_such_temp"),
            file,
        };
        let log = LogCapture::start();
        // the file's write runs behind the call, so the next one reports it
        spill.write(b"first").await.unwrap();
        let error = spill.write(b"second").await.unwrap_err();
        assert!(matches!(error, FactError::StorageFull), "{error:?}");
        spill.discard().await;
        let events = log.events();
        assert_eq!(events.len(), 1, "{events:#?}");
        assert_eq!(events[0].level, tracing::Level::ERROR);
        assert_eq!(events[0].message, "fact storage is full");
    }

    /// The last write's failure is the commit's: the file reports a write only
    /// at the next call on it, and there is no next write to report this one.
    #[tokio::test]
    async fn a_commit_reports_a_disk_that_filled_on_the_last_write() {
        let file = tokio::fs::File::options()
            .write(true)
            .open("/dev/full")
            .await
            .unwrap();
        let mut spill = SpillFile {
            tmp_path: PathBuf::from("/dev/null/no_such_temp"),
            file,
        };
        let log = LogCapture::start();
        spill.write(b"last").await.unwrap();
        let error = spill
            .commit(
                Path::new("/dev/null/no_such_dir"),
                &ContentHash::blake3(b"last"),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, FactError::StorageFull), "{error:?}");
        let events = log.events();
        assert_eq!(events.len(), 1, "{events:#?}");
        assert_eq!(events[0].message, "fact storage is full");
    }

    /// Names the facts dir the size-limited child writes to.
    const SIZE_LIMITED_CHILD_DIR_ENV: &str = "FUZ_FACT_TEST_SIZE_LIMITED_CHILD_DIR";

    /// Printed by the child once its assertions hold.
    const SIZE_LIMITED_CHILD_PASSED: &str = "size-limited-child: both writes refused";

    /// A write that stops partway publishes nothing, whichever path wrote it.
    ///
    /// The kernel cuts the last write short at the process's file size limit,
    /// as a disk that fills does, and the temp still syncs and renames after
    /// it. The limit is inherited, so the parent re-runs this test binary under
    /// a shell that sets it, ignoring `SIGXFSZ` so the write answers an error
    /// in place of killing the child.
    #[test]
    fn a_write_cut_short_publishes_nothing() {
        let tmp = tempfile_root();
        // POSIX `ulimit -f` counts 512-byte units: 64 KiB
        let output = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 128 && exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "disk::tests::the_size_limited_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SIZE_LIMITED_CHILD_DIR_ENV, &tmp)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "child failed ({:?}):\n{stdout}\n{stderr}",
            output.status
        );
        assert!(
            stdout.contains(SIZE_LIMITED_CHILD_PASSED),
            "{stdout}\n{stderr}"
        );
    }

    /// The child: a buffered and a streamed put, each twice the size limit. A
    /// no-op outside the parent's re-run.
    #[tokio::test]
    async fn the_size_limited_child() {
        let Some(tmp) = std::env::var_os(SIZE_LIMITED_CHILD_DIR_ENV).map(PathBuf::from) else {
            return;
        };
        let assert_refused = |path: &str, data: &[u8], error: Option<FactError>| {
            let (shard, rest) = fact_disk_path(&ContentHash::blake3(data)).unwrap();
            let published = std::fs::metadata(tmp.join(shard).join(rest)).map(|m| m.len());
            assert!(
                matches!(&error, Some(FactError::Io(e)) if e.kind() == ErrorKind::FileTooLarge),
                "{path}: answered {error:?}, published {published:?} of {} bytes",
                data.len()
            );
            assert!(published.is_err(), "{path}: published {published:?} bytes");
            assert_eq!(count_dir(&tmp.join(FACT_TMP_DIRNAME)), 0, "{path}: temp");
        };

        // one write, cut partway
        let buffered = vec![1u8; 128 * 1024];
        let result = write_fact_atomic(&tmp, &ContentHash::blake3(&buffered), &buffered).await;
        assert_refused("buffered", &buffered, result.err());

        // one chunk to the limit, then a last one past it
        let streamed = vec![2u8; 2 * STREAM_CHUNK_BYTES];
        let result = stream_to_storage(boxed_reader(&streamed), usize::MAX, Some(&tmp), 16).await;
        assert_refused("streamed", &streamed, result.err());

        println!("{SIZE_LIMITED_CHILD_PASSED}");
    }

    #[test]
    fn disk_path_splits_shard_rest() {
        let h = ContentHash::blake3(b"hello");
        let (shard, rest) = fact_disk_path(&h).unwrap();
        assert_eq!(shard.len(), 2);
        assert_eq!(rest.len(), 62);
        assert_eq!(format!("{shard}{rest}"), h.to_hex());
    }

    #[test]
    fn mint_and_parse_file_url_round_trip() {
        let h = ContentHash::blake3(b"abc");
        let url = mint_file_fact_url(&h).unwrap();
        let (shard, rest) = fact_disk_path(&h).unwrap();
        assert_eq!(url, format!("file:{shard}/{rest}"));
        let parsed = parse_file_fact_url(&url).unwrap();
        assert_eq!(parsed.shard, shard);
        assert_eq!(parsed.rest, rest);
    }

    /// A non-BLAKE3 hash has no disk address, even one whose hex is the same
    /// length.
    #[test]
    fn disk_path_refuses_another_algorithm() {
        assert!(fact_disk_path(&ContentHash::sha256(b"hello")).is_none());
        assert!(fact_disk_path(&ContentHash::sha512(b"hello")).is_none());
        assert!(mint_file_fact_url(&ContentHash::sha256(b"hello")).is_none());
    }

    /// The URL is the address of its own hash and no other.
    #[test]
    fn parsed_url_addresses_only_its_own_hash() {
        let h = ContentHash::blake3(b"abc");
        let other = ContentHash::blake3(b"abd");
        let parsed = parse_file_fact_url(&mint_file_fact_url(&h).unwrap()).unwrap();
        assert!(parsed.addresses(&h));
        assert!(!parsed.addresses(&other));
        // the same hex under another algorithm is not the same address
        let sha_bytes = ContentHash::from_bytes(HashAlgo::Sha256, h.as_bytes().to_vec()).unwrap();
        assert!(!parsed.addresses(&sha_bytes));
    }

    /// Uppercase hex names the same digest but is not the form the store
    /// writes, so it is refused like any other off-grammar URL.
    #[test]
    fn parse_refuses_uppercase_hex() {
        let url = mint_file_fact_url(&ContentHash::blake3(b"abc")).unwrap();
        let body = url.strip_prefix("file:").unwrap();
        assert!(parse_file_fact_url(&format!("file:{}", body.to_ascii_uppercase())).is_none());
        let one_upper = body.replacen(|c: char| c.is_ascii_alphabetic(), "F", 1);
        assert!(parse_file_fact_url(&format!("file:{one_upper}")).is_none());
    }

    #[test]
    fn parse_rejects_traversal_and_malformed() {
        assert!(parse_file_fact_url("file:../../etc/passwd").is_none());
        assert!(
            parse_file_fact_url(
                "file:zz/0000000000000000000000000000000000000000000000000000000000000z"
            )
            .is_none()
        );
        assert!(parse_file_fact_url("https://x/y").is_none());
        // wrong lengths (old `<hash>/content` shape and a short rest)
        assert!(parse_file_fact_url("file:blake3:dead/content").is_none());
        assert!(parse_file_fact_url("file:af/dead").is_none());
    }

    #[tokio::test]
    async fn atomic_write_lands_at_shard_rest() {
        let tmp = tempfile_root();
        let h = ContentHash::blake3(b"hello world");
        let url = write_fact_atomic(&tmp, &h, b"hello world").await.unwrap();
        assert_eq!(url, mint_file_fact_url(&h).unwrap());
        let (shard, rest) = fact_disk_path(&h).unwrap();
        let bytes = tokio::fs::read(tmp.join(&shard).join(&rest)).await.unwrap();
        assert_eq!(bytes, b"hello world");
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn stream_small_stays_embedded() {
        let data = b"a small embedded body";
        let out = stream_to_storage(
            boxed_reader(data),
            usize::MAX,
            None,
            FACT_EMBEDDED_THRESHOLD_DEFAULT,
        )
        .await
        .unwrap();
        assert_eq!(out.hash, ContentHash::blake3(data));
        assert_eq!(out.size, i64::try_from(data.len()).unwrap());
        match out.placement {
            StreamPlacement::Embedded(bytes) => assert_eq!(bytes, data),
            StreamPlacement::Disk => panic!("small body should stay embedded"),
        }
    }

    #[tokio::test]
    async fn stream_large_spills_to_shard_rest_cas() {
        let tmp = tempfile_root();
        let data = vec![7u8; 64];
        let out = stream_to_storage(boxed_reader(&data), usize::MAX, Some(&tmp), 16)
            .await
            .unwrap();
        assert_eq!(out.hash, ContentHash::blake3(&data));
        assert!(matches!(out.placement, StreamPlacement::Disk));
        let (shard, rest) = fact_disk_path(&out.hash).unwrap();
        let content = tokio::fs::read(tmp.join(&shard).join(&rest)).await.unwrap();
        assert_eq!(content, data);
        assert_eq!(
            count_dir(&tmp.join(FACT_TMP_DIRNAME)),
            0,
            "temp renamed away"
        );
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn stream_repeat_put_heals_corrupt_cas_file() {
        let tmp = tempfile_root();
        let data = vec![3u8; 128 * 1024];
        let first = stream_to_storage(boxed_reader(&data), usize::MAX, Some(&tmp), 16)
            .await
            .unwrap();
        let (shard, rest) = fact_disk_path(&first.hash).unwrap();
        let cas_path = tmp.join(&shard).join(&rest);
        tokio::fs::write(&cas_path, b"corrupt").await.unwrap();
        let second = stream_to_storage(boxed_reader(&data), usize::MAX, Some(&tmp), 16)
            .await
            .unwrap();
        assert_eq!(first.hash, second.hash);
        assert!(matches!(second.placement, StreamPlacement::Disk));
        assert_eq!(
            tokio::fs::read(&cas_path).await.unwrap(),
            data,
            "the verified temp replaced the corrupt file"
        );
        assert_eq!(count_dir(&tmp.join(FACT_TMP_DIRNAME)), 0, "no temp lingers");
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn stream_cap_exceeded_cleans_temp() {
        let tmp = tempfile_root();
        let data = vec![1u8; 128 * 1024];
        let err = stream_to_storage(boxed_reader(&data), 100 * 1024, Some(&tmp), 16)
            .await
            .expect_err("over-cap stream must reject");
        assert!(matches!(err, FactError::PayloadTooLarge));
        assert_eq!(
            count_dir(&tmp.join(FACT_TMP_DIRNAME)),
            0,
            "aborted temp unlinked"
        );
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn stream_oversize_without_facts_dir_errors() {
        let data = vec![9u8; 64];
        let err = stream_to_storage(boxed_reader(&data), usize::MAX, None, 16)
            .await
            .expect_err("oversize without facts_dir must reject");
        assert!(matches!(err, FactError::PayloadTooLarge));
    }

    #[tokio::test]
    async fn sweep_orphan_temps_respects_age_and_missing_dir() {
        let tmp = tempfile_root();
        assert_eq!(sweep_orphan_temps(&tmp, Duration::from_secs(3600)).await, 0);
        let tmp_dir = tmp.join(FACT_TMP_DIRNAME);
        tokio::fs::create_dir_all(&tmp_dir).await.unwrap();
        tokio::fs::write(tmp_dir.join("a.tmp"), b"x").await.unwrap();
        tokio::fs::write(tmp_dir.join("b.tmp"), b"y").await.unwrap();
        assert_eq!(sweep_orphan_temps(&tmp, Duration::from_secs(3600)).await, 0);
        assert_eq!(sweep_orphan_temps(&tmp, Duration::ZERO).await, 2);
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    /// Write a temp under `tmp_dir` whose mtime is past the orphan max age.
    fn write_orphan(tmp_dir: &Path, name: &str) -> PathBuf {
        let path = tmp_dir.join(name);
        std::fs::write(&path, b"left by a crash").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::now() - ORPHAN_TEMP_MAX_AGE - Duration::from_secs(60))
            .unwrap();
        path
    }

    /// Yield until `path` is gone. The sweep's file I/O runs off the paused
    /// clock, so this waits on real progress, bounded in real time; the tokio
    /// clock moves only when the test advances it, since the yielding test
    /// task never lets the runtime idle.
    async fn until_removed(path: &Path, why: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while path.exists() {
            assert!(std::time::Instant::now() < deadline, "{why}");
            tokio::task::yield_now().await;
        }
    }

    /// The sweeper end to end: its startup sweep reaps an orphan and spares a
    /// fresh temp with no interval to wait out, a later orphan goes at the
    /// next interval and not before, and cancelling the token ends the task.
    #[tokio::test(start_paused = true)]
    async fn the_sweeper_reaps_at_startup_and_on_its_interval_until_cancelled() {
        let root = tempfile::tempdir().unwrap();
        let tmp_dir = root.path().join(FACT_TMP_DIRNAME);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let in_flight = tmp_dir.join("in_flight");
        std::fs::write(&in_flight, b"an upload still streaming").unwrap();
        let orphan = write_orphan(&tmp_dir, "orphan");

        let started = tokio::time::Instant::now();
        let shutdown = CancellationToken::new();
        let sweeper = spawn_orphan_temp_sweeper(root.path().to_path_buf(), shutdown.clone());

        until_removed(&orphan, "the startup sweep reaps the orphan").await;
        assert_eq!(started.elapsed(), Duration::ZERO, "with no interval waited");
        assert!(in_flight.exists(), "a fresh temp is spared");

        // a crash leaves another; nothing reaps it short of the interval
        let later = write_orphan(&tmp_dir, "later");
        tokio::time::advance(ORPHAN_TEMP_SWEEP_INTERVAL * 9 / 10).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(later.exists(), "no sweep before the interval is up");
        tokio::time::advance(ORPHAN_TEMP_SWEEP_INTERVAL / 10).await;
        assert_eq!(started.elapsed(), ORPHAN_TEMP_SWEEP_INTERVAL);
        until_removed(&later, "the interval sweep reaps the later orphan").await;
        assert!(in_flight.exists(), "a fresh temp is still spared");
        assert!(!sweeper.is_finished(), "the sweeper runs until shutdown");

        shutdown.cancel();
        // bounded on the paused clock, should the sweeper ignore its token
        tokio::time::timeout(ORPHAN_TEMP_SWEEP_INTERVAL * 3, sweeper)
            .await
            .expect("cancelling the token ends the sweeper")
            .expect("the sweeper ends cleanly");
    }
}
