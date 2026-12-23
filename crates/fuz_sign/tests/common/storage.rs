//! Release storage that misbehaves in one way, or counts what it serves.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use fuz_storage::{FileStorage, Storage, StorageBackendKind, StorageError};

/// How a [`TestingStorage`] departs from the storage under it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StorageFault {
    /// Takes every upload and then denies having it.
    Vanishing,
    /// Refuses to be listed.
    Unlistable,
    /// Lists its keys in reverse.
    ListsReversed,
}

/// File storage with at most one [`StorageFault`], counting the tarballs
/// downloaded from it, so a test can assert a refusal came before any release
/// bytes were fetched.
pub struct TestingStorage {
    inner: FileStorage,
    fault: Option<StorageFault>,
    tarballs: AtomicUsize,
}

impl TestingStorage {
    pub const fn new(inner: FileStorage) -> Self {
        Self {
            inner,
            fault: None,
            tarballs: AtomicUsize::new(0),
        }
    }

    pub const fn faulty(inner: FileStorage, fault: StorageFault) -> Self {
        Self {
            inner,
            fault: Some(fault),
            tarballs: AtomicUsize::new(0),
        }
    }

    /// How many tarballs were downloaded, a failed download included.
    pub fn tarballs(&self) -> usize {
        self.tarballs.load(Ordering::SeqCst)
    }
}

impl Storage for TestingStorage {
    fn backend_kind(&self) -> StorageBackendKind {
        self.inner.backend_kind()
    }
    async fn upload(&self, path: &str, data: &[u8]) -> Result<(), StorageError> {
        self.inner.upload(path, data).await
    }
    async fn download(&self, path: &str) -> Result<Vec<u8>, StorageError> {
        self.inner.download(path).await
    }
    async fn download_capped(&self, path: &str, max: u64) -> Result<Vec<u8>, StorageError> {
        self.inner.download_capped(path, max).await
    }
    async fn download_to_file(&self, path: &str, dest: &Path) -> Result<u64, StorageError> {
        self.tarballs.fetch_add(1, Ordering::SeqCst);
        self.inner.download_to_file(path, dest).await
    }
    async fn upload_file(&self, path: &str, src: &Path) -> Result<(), StorageError> {
        self.inner.upload_file(path, src).await
    }
    async fn exists(&self, path: &str) -> Result<bool, StorageError> {
        if self.fault == Some(StorageFault::Vanishing) {
            return Ok(false);
        }
        self.inner.exists(path).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        if self.fault == Some(StorageFault::Unlistable) {
            return Err(StorageError::PermissionDenied {
                backend: self.backend_kind(),
                path: prefix.to_string(),
            });
        }
        let mut keys = self.inner.list(prefix).await?;
        if self.fault == Some(StorageFault::ListsReversed) {
            keys.reverse();
        }
        Ok(keys)
    }
    async fn delete(&self, path: &str) -> Result<(), StorageError> {
        self.inner.delete(path).await
    }
}
