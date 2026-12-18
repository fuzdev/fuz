//! Where a resolver gets packuments: the [`PackumentSource`] trait, its
//! offline and fixture implementations ([`OnlineMetadata`](super::OnlineMetadata)
//! is the online one), and [`MetadataSession`], the per-run layer over any
//! source that holds the in-run memo and the refetch-once rule.
//!
//! **The refetch-once rule.** npm answers a version missing from a stale
//! cached packument with `ETARGET` until the user clears its cache. fuzi
//! refetches that one document unconditionally, once per run, and
//! then refuses: [`MetadataSession::version`] is the rule, and a resolver
//! that finds a version missing calls it rather than
//! [`MetadataSession::refetch`] by hand. Offline, a refetch is impossible, so
//! a version missing from the cache is [`FuziError::OfflineMetadataMiss`]
//! (cause `stale`) rather than a claim about the registry.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use super::cache::{CacheLookup, MetadataCache};
use super::endpoint::Registry;
use super::name::PackageName;
use super::packument::{Doctype, Packument};
use crate::{FuziError, MetadataMissCause};

/// A source of packuments.
///
/// **Not object-safe**: the methods return `impl Future` (RPITIT); a resolver
/// takes a source as a generic bound. The run's memo and refetch-once rule
/// are [`MetadataSession`]'s, so an implementation answers every call afresh.
pub trait PackumentSource {
    /// `name`'s `doctype` document — revalidated against the registry
    /// (online) or as cached (offline).
    fn packument(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> impl Future<Output = Result<Packument, FuziError>> + Send;

    /// `name`'s `doctype` document fetched again with no conditional
    /// request, replacing what is cached.
    fn refetch(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> impl Future<Output = Result<Packument, FuziError>> + Send;
}

/// Packuments from the metadata cache alone (`--offline`): never a request.
#[derive(Debug, Clone)]
pub struct OfflineMetadata {
    registry: Registry,
    cache: MetadataCache,
}

impl OfflineMetadata {
    /// Read npm's public registry's entries in `cache`.
    #[must_use]
    pub fn new(cache: MetadataCache) -> Self {
        Self {
            registry: Registry::npmjs(),
            cache,
        }
    }

    /// Read the entries of an unchecked (loopback) registry.
    #[cfg(test)]
    pub(crate) const fn for_tests(registry: Registry, cache: MetadataCache) -> Self {
        Self { registry, cache }
    }
}

impl OfflineMetadata {
    fn lookup(&self, name: &PackageName, doctype: Doctype) -> Result<Packument, FuziError> {
        let miss = |cause| FuziError::OfflineMetadataMiss {
            name: name.to_string(),
            cause,
        };
        match self.cache.lookup(&self.registry, name, doctype)? {
            CacheLookup::Hit(hit) => Ok(hit.packument),
            CacheLookup::Absent => Err(miss(MetadataMissCause::Absent)),
            CacheLookup::Corrupt { .. } => Err(miss(MetadataMissCause::Corrupt)),
        }
    }
}

impl PackumentSource for OfflineMetadata {
    fn packument(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
        std::future::ready(self.lookup(name, doctype))
    }

    fn refetch(
        &self,
        name: &PackageName,
        _doctype: Doctype,
    ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
        std::future::ready(Err(FuziError::OfflineMetadataMiss {
            name: name.to_string(),
            cause: MetadataMissCause::Stale,
        }))
    }
}

/// In-memory packuments for tests.
///
/// Each name's documents are JSON bytes, parsed and checked on every call as a
/// fetched one is. A name with no document is [`FuziError::PackageNotFound`].
/// Counts the calls it answers. Built only for tests (this crate's, and a
/// dependent's through the `test_fixtures` feature).
#[cfg(any(test, feature = "test_fixtures"))]
#[derive(Debug, Default)]
pub struct FixtureMetadata {
    documents: HashMap<(String, Doctype), Vec<u8>>,
    refetched: HashMap<(String, Doctype), Vec<u8>>,
    calls: Mutex<HashMap<String, (usize, usize)>>,
}

#[cfg(any(test, feature = "test_fixtures"))]
impl FixtureMetadata {
    /// An empty fixture.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Serve `body` as `name`'s `doctype` document.
    #[must_use]
    pub fn with(mut self, name: &str, doctype: Doctype, body: impl Into<Vec<u8>>) -> Self {
        self.documents
            .insert((name.to_string(), doctype), body.into());
        self
    }

    /// Serve `body` to a refetch of `name`'s `doctype` document (otherwise a
    /// refetch gets what [`FixtureMetadata::with`] set).
    #[must_use]
    pub fn with_refetched(
        mut self,
        name: &str,
        doctype: Doctype,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        self.refetched
            .insert((name.to_string(), doctype), body.into());
        self
    }

    /// How many `(packument, refetch)` calls `name` got.
    #[must_use]
    pub fn calls(&self, name: &str) -> (usize, usize) {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .copied()
            .unwrap_or_default()
    }

    fn answer(
        &self,
        name: &PackageName,
        doctype: Doctype,
        refetch: bool,
    ) -> Result<Packument, FuziError> {
        {
            let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
            let count = calls.entry(name.to_string()).or_default();
            if refetch {
                count.1 += 1;
            } else {
                count.0 += 1;
            }
        }
        let key = (name.to_string(), doctype);
        let body = refetch
            .then(|| self.refetched.get(&key))
            .flatten()
            .or_else(|| self.documents.get(&key))
            .ok_or_else(|| FuziError::PackageNotFound {
                name: name.to_string(),
            })?;
        Packument::from_json(body, name).map_err(|detail| FuziError::PackumentMalformed {
            name: name.to_string(),
            detail,
        })
    }
}

#[cfg(any(test, feature = "test_fixtures"))]
impl PackumentSource for FixtureMetadata {
    fn packument(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
        std::future::ready(self.answer(name, doctype, false))
    }

    fn refetch(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
        std::future::ready(self.answer(name, doctype, true))
    }
}

/// One run's view of a [`PackumentSource`]: each document is asked for once
/// and memoized (`name`, document → `Arc<Packument>`), and of each
/// document's successful refetches the run keeps one.
///
/// Two concurrent first requests for one document may both reach the
/// source, and so may two concurrent first refetches of one document (a
/// document counts as refetched only once a refetch succeeds, so a failed one
/// never turns a later miss into `version_not_found`). A first request's
/// answer never replaces a memoized one, and of concurrent refetches the
/// first to land is kept, so a document that lands late never displaces a
/// refetched one.
#[derive(Debug)]
pub struct MetadataSession<S> {
    source: S,
    memo: Mutex<HashMap<(PackageName, Doctype), Arc<Packument>>>,
    refetched: Mutex<HashSet<(PackageName, Doctype)>>,
}

impl<S: PackumentSource + Sync> MetadataSession<S> {
    /// A session with an empty memo.
    #[must_use]
    pub fn new(source: S) -> Self {
        Self {
            source,
            memo: Mutex::new(HashMap::new()),
            refetched: Mutex::new(HashSet::new()),
        }
    }

    /// The source underneath.
    #[must_use]
    pub const fn source(&self) -> &S {
        &self.source
    }

    fn memoized(&self, name: &PackageName, doctype: Doctype) -> Option<Arc<Packument>> {
        self.memo
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(name.clone(), doctype))
            .cloned()
    }

    /// Memoize `packument`: with `replace` (the run's first successful
    /// refetch) it takes the slot; otherwise only an empty one — the memo's
    /// answer is the one returned.
    fn remember(
        &self,
        name: &PackageName,
        doctype: Doctype,
        packument: Packument,
        replace: bool,
    ) -> Arc<Packument> {
        let mut memo = self.memo.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (name.clone(), doctype);
        if replace {
            let packument = Arc::new(packument);
            memo.insert(key, Arc::clone(&packument));
            packument
        } else {
            Arc::clone(memo.entry(key).or_insert_with(|| Arc::new(packument)))
        }
    }

    /// `name`'s `doctype` document: the memo's, or the source's (then
    /// memoized — or, if another answer landed first, that one).
    ///
    /// # Errors
    ///
    /// The source's error.
    pub async fn packument(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> Result<Arc<Packument>, FuziError> {
        if let Some(hit) = self.memoized(name, doctype) {
            return Ok(hit);
        }
        let packument = self.source.packument(name, doctype).await?;
        Ok(self.remember(name, doctype, packument, false))
    }

    /// Refetch `name`'s `doctype` document unconditionally — until a refetch
    /// of this document has succeeded this run. Calls after that get
    /// [`MetadataSession::packument`]'s answer and reach no source; a failed
    /// refetch leaves the document unrefetched, so the next miss asks again;
    /// a caller that continues past a failure bounds the retries.
    ///
    /// # Errors
    ///
    /// The source's error.
    pub async fn refetch(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> Result<Arc<Packument>, FuziError> {
        let key = (name.clone(), doctype);
        let done = self
            .refetched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&key);
        if done {
            return self.packument(name, doctype).await;
        }
        let packument = self.source.refetch(name, doctype).await?;
        // Memoized and marked under the one lock: a concurrent refetch that
        // landed first keeps its document, and no call sees the document
        // marked refetched while the memo still holds the old one. Lock
        // order is `refetched` then `memo`; nothing takes them the other way.
        let mut refetched = self
            .refetched
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let first = !refetched.contains(&key);
        let packument = self.remember(name, doctype, packument, first);
        refetched.insert(key);
        Ok(packument)
    }

    /// `name`'s `doctype` document, holding `version` — refetched once if
    /// the version is missing (the refetch-once rule, module doc).
    ///
    /// # Errors
    ///
    /// [`FuziError::VersionNotFound`] when the version is still missing
    /// after the run's one refetch of this document; the source's error
    /// otherwise.
    pub async fn version(
        &self,
        name: &PackageName,
        version: &str,
        doctype: Doctype,
    ) -> Result<Arc<Packument>, FuziError> {
        let packument = self.packument(name, doctype).await?;
        if packument.versions.contains_key(version) {
            return Ok(packument);
        }
        let packument = self.refetch(name, doctype).await?;
        if packument.versions.contains_key(version) {
            return Ok(packument);
        }
        Err(FuziError::VersionNotFound {
            name: name.to_string(),
            version: version.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(raw: &str) -> PackageName {
        PackageName::parse(raw).unwrap()
    }

    fn doc(name: &str, versions: &[&str]) -> String {
        let versions: Vec<String> = versions
            .iter()
            .map(|v| {
                format!(r#""{v}":{{"version":"{v}","dist":{{"tarball":"https://registry.npmjs.org/x.tgz"}}}}"#)
            })
            .collect();
        format!(
            r#"{{"name":"{name}","versions":{{{}}}}}"#,
            versions.join(",")
        )
    }

    #[tokio::test]
    async fn the_memo_answers_a_repeat_without_the_source() {
        let session = MetadataSession::new(FixtureMetadata::new().with(
            "a",
            Doctype::Abbreviated,
            doc("a", &["1.0.0"]),
        ));
        let first = session
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap();
        let second = session
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(session.source().calls("a"), (1, 0));
        // The other document is its own memo entry.
        let full = session
            .packument(&name("a"), Doctype::Full)
            .await
            .unwrap_err();
        assert_eq!(full.kind(), "package_not_found");
        assert_eq!(session.source().calls("a"), (2, 0));
    }

    #[tokio::test]
    async fn a_missing_version_refetches_once_then_is_found() {
        let session = MetadataSession::new(
            FixtureMetadata::new()
                .with("a", Doctype::Abbreviated, doc("a", &["1.0.0"]))
                .with_refetched("a", Doctype::Abbreviated, doc("a", &["1.0.0", "1.1.0"])),
        );
        let p = session
            .version(&name("a"), "1.1.0", Doctype::Abbreviated)
            .await
            .unwrap();
        assert!(p.versions.contains_key("1.1.0"));
        assert_eq!(session.source().calls("a"), (1, 1));
        // The refetched document is the memo's now.
        let again = session
            .version(&name("a"), "1.1.0", Doctype::Abbreviated)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&p, &again));
        assert_eq!(session.source().calls("a"), (1, 1));
    }

    #[tokio::test]
    async fn a_version_still_missing_after_the_refetch_is_version_not_found() {
        let session = MetadataSession::new(FixtureMetadata::new().with(
            "@s/a",
            Doctype::Abbreviated,
            doc("@s/a", &["1.0.0"]),
        ));
        let err = session
            .version(&name("@s/a"), "9.9.9", Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "version_not_found");
        assert_eq!(
            err.to_string(),
            "@s/a@9.9.9 is not in the registry's metadata (refetched once) — check the version, or wait for the registry to publish it"
        );
        assert_eq!(session.source().calls("@s/a"), (1, 1));
        // A second missing version of the same package refetches nothing more.
        let err = session
            .version(&name("@s/a"), "8.0.0", Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "version_not_found");
        assert_eq!(session.source().calls("@s/a"), (1, 1));
        // The package's other document has a refetch of its own.
        let session = MetadataSession::new(
            FixtureMetadata::new()
                .with("b", Doctype::Abbreviated, doc("b", &["1.0.0"]))
                .with("b", Doctype::Full, doc("b", &["1.0.0"])),
        );
        let b = name("b");
        assert!(
            session
                .version(&b, "2.0.0", Doctype::Abbreviated)
                .await
                .is_err()
        );
        assert!(session.version(&b, "2.0.0", Doctype::Full).await.is_err());
        assert_eq!(session.source().calls("b"), (2, 2));
    }

    /// A source whose refetch yields once before answering, so two
    /// sessions' calls interleave; optionally failing the first refetch.
    struct Yielding {
        inner: FixtureMetadata,
        fail_first_refetch: std::sync::atomic::AtomicBool,
    }

    impl PackumentSource for Yielding {
        fn packument(
            &self,
            name: &PackageName,
            doctype: Doctype,
        ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
            self.inner.packument(name, doctype)
        }

        async fn refetch(
            &self,
            name: &PackageName,
            doctype: Doctype,
        ) -> Result<Packument, FuziError> {
            tokio::task::yield_now().await;
            if self
                .fail_first_refetch
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(FuziError::MetadataFetch {
                    name: name.to_string(),
                    reason: "HTTP 503".into(),
                });
            }
            self.inner.refetch(name, doctype).await
        }
    }

    fn yielding(fail_first_refetch: bool) -> MetadataSession<Yielding> {
        MetadataSession::new(Yielding {
            inner: FixtureMetadata::new()
                .with("a", Doctype::Abbreviated, doc("a", &["1.0.0"]))
                .with_refetched("a", Doctype::Abbreviated, doc("a", &["1.0.0", "1.1.0"])),
            fail_first_refetch: std::sync::atomic::AtomicBool::new(fail_first_refetch),
        })
    }

    #[tokio::test]
    async fn a_failed_refetch_leaves_the_document_unrefetched() {
        let session = yielding(true);
        let a = name("a");
        // The refetch fails as the source's error, not `version_not_found`.
        let err = session
            .version(&a, "1.1.0", Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "fetch", "{err}");
        // The next miss gets its refetch, and finds the version.
        session
            .version(&a, "1.1.0", Doctype::Abbreviated)
            .await
            .unwrap();
        assert_eq!(session.source().inner.calls("a"), (1, 1));
    }

    #[tokio::test]
    async fn concurrent_misses_both_find_the_version() {
        let session = yielding(false);
        let a = name("a");
        let (one, two) = tokio::join!(
            session.version(&a, "1.1.0", Doctype::Abbreviated),
            session.version(&a, "1.1.0", Doctype::Abbreviated),
        );
        one.unwrap();
        two.unwrap();
    }

    /// A source whose first `packument` answer is slow (it yields many
    /// times), so a refetch started after it finishes first.
    struct SlowFirst {
        inner: FixtureMetadata,
        first: std::sync::atomic::AtomicBool,
    }

    impl PackumentSource for SlowFirst {
        async fn packument(
            &self,
            name: &PackageName,
            doctype: Doctype,
        ) -> Result<Packument, FuziError> {
            if self.first.swap(false, std::sync::atomic::Ordering::SeqCst) {
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
            }
            self.inner.packument(name, doctype).await
        }

        fn refetch(
            &self,
            name: &PackageName,
            doctype: Doctype,
        ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
            self.inner.refetch(name, doctype)
        }
    }

    #[tokio::test]
    async fn a_late_first_answer_never_displaces_a_refetched_document() {
        let session = MetadataSession::new(SlowFirst {
            inner: FixtureMetadata::new()
                .with("a", Doctype::Abbreviated, doc("a", &["1.0.0"]))
                .with_refetched("a", Doctype::Abbreviated, doc("a", &["1.0.0", "1.1.0"])),
            first: std::sync::atomic::AtomicBool::new(true),
        });
        let a = name("a");
        let (slow, fast) = tokio::join!(
            session.packument(&a, Doctype::Abbreviated),
            session.version(&a, "1.1.0", Doctype::Abbreviated),
        );
        slow.unwrap();
        fast.unwrap();
        // The slow first answer landed last; the refetched document stays.
        session
            .version(&a, "1.1.0", Doctype::Abbreviated)
            .await
            .unwrap();
        assert_eq!(session.source().inner.calls("a"), (2, 1));
    }

    /// A source whose first refetch lands quickly with 1.1.0 and whose
    /// second lands later without it.
    struct TwoRefetches {
        refetches: std::sync::atomic::AtomicUsize,
    }

    impl PackumentSource for TwoRefetches {
        fn packument(
            &self,
            name: &PackageName,
            _doctype: Doctype,
        ) -> impl Future<Output = Result<Packument, FuziError>> + Send {
            std::future::ready(Ok(Packument::from_json(
                doc("a", &["1.0.0"]).as_bytes(),
                name,
            )
            .unwrap()))
        }

        async fn refetch(
            &self,
            name: &PackageName,
            _doctype: Doctype,
        ) -> Result<Packument, FuziError> {
            let n = self
                .refetches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (yields, versions): (usize, &[&str]) = if n == 0 {
                (1, &["1.0.0", "1.1.0"])
            } else {
                (5, &["1.0.0"])
            };
            for _ in 0..yields {
                tokio::task::yield_now().await;
            }
            Ok(Packument::from_json(doc("a", versions).as_bytes(), name).unwrap())
        }
    }

    #[tokio::test]
    async fn concurrent_refetches_keep_the_first_to_land() {
        let session = MetadataSession::new(TwoRefetches {
            refetches: std::sync::atomic::AtomicUsize::new(0),
        });
        let a = name("a");
        let (one, two) = tokio::join!(
            session.version(&a, "1.1.0", Doctype::Abbreviated),
            session.version(&a, "1.1.0", Doctype::Abbreviated),
        );
        one.unwrap();
        two.unwrap();
        session
            .version(&a, "1.1.0", Doctype::Abbreviated)
            .await
            .unwrap();
        assert_eq!(
            session
                .source()
                .refetches
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
    }

    /// A source that delays each answer by a few yields and, now and then, a
    /// short blocking pause, so tasks on several worker threads interleave.
    struct Jitter {
        inner: FixtureMetadata,
        seed: std::sync::atomic::AtomicUsize,
    }

    impl Jitter {
        async fn jitter(&self) {
            let s = self
                .seed
                .fetch_add(7919, std::sync::atomic::Ordering::SeqCst);
            for _ in 0..(s % 13) {
                tokio::task::yield_now().await;
            }
            if s.is_multiple_of(3) {
                std::thread::sleep(std::time::Duration::from_micros((s % 50) as u64));
            }
        }
    }

    impl PackumentSource for Jitter {
        async fn packument(
            &self,
            name: &PackageName,
            doctype: Doctype,
        ) -> Result<Packument, FuziError> {
            self.jitter().await;
            self.inner.packument(name, doctype).await
        }

        async fn refetch(
            &self,
            name: &PackageName,
            doctype: Doctype,
        ) -> Result<Packument, FuziError> {
            self.jitter().await;
            self.inner.refetch(name, doctype).await
        }
    }

    /// Requests, version lookups, and refetches racing on worker threads:
    /// once everything lands, a document marked refetched is the refetched
    /// one in the memo, and the version it added resolves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_calls_leave_the_refetched_document_memoized() {
        for round in 0..40_usize {
            let session = Arc::new(MetadataSession::new(Jitter {
                inner: FixtureMetadata::new()
                    .with("a", Doctype::Abbreviated, doc("a", &["1.0.0"]))
                    .with_refetched("a", Doctype::Abbreviated, doc("a", &["1.0.0", "1.1.0"])),
                seed: (round * 31).into(),
            }));
            let mut tasks = Vec::new();
            for i in 0..12 {
                let session = Arc::clone(&session);
                tasks.push(tokio::spawn(async move {
                    let a = name("a");
                    match i % 3 {
                        0 => session
                            .version(&a, "1.1.0", Doctype::Abbreviated)
                            .await
                            .map(|_| ()),
                        1 => session
                            .packument(&a, Doctype::Abbreviated)
                            .await
                            .map(|_| ()),
                        _ => session.refetch(&a, Doctype::Abbreviated).await.map(|p| {
                            assert!(p.versions.contains_key("1.1.0"));
                        }),
                    }
                }));
            }
            for task in tasks {
                task.await.unwrap().unwrap();
            }
            let a = name("a");
            let key = (a.clone(), Doctype::Abbreviated);
            assert!(session.refetched.lock().unwrap().contains(&key));
            let memo = session.memoized(&a, Doctype::Abbreviated).unwrap();
            assert!(memo.versions.contains_key("1.1.0"), "round {round}");
            session
                .version(&a, "1.1.0", Doctype::Abbreviated)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn offline_a_missing_version_is_a_stale_miss_not_a_registry_claim() {
        let dir = tempfile::tempdir().unwrap();
        let cache = MetadataCache::at(dir.path().to_path_buf());
        let registry = Registry::npmjs();
        let n = name("a");
        let session = MetadataSession::new(OfflineMetadata::new(cache.clone()));
        let err = session
            .packument(&n, Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                FuziError::OfflineMetadataMiss {
                    cause: MetadataMissCause::Absent,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "metadata for a is not cached (re-run without --offline to fetch it)"
        );
        assert_eq!(err.exit_code(), 69);
        cache
            .store(
                &registry,
                &n,
                Doctype::Abbreviated,
                None,
                doc("a", &["1.0.0"]).as_bytes(),
            )
            .unwrap();
        let session = MetadataSession::new(OfflineMetadata::new(cache));
        assert!(
            session
                .version(&n, "1.0.0", Doctype::Abbreviated)
                .await
                .is_ok()
        );
        // Every missing version, the first and the next, is a stale miss:
        // an offline refetch never succeeds, so it never counts as done.
        for missing in ["2.0.0", "3.0.0", "2.0.0"] {
            let err = session
                .version(&n, missing, Doctype::Abbreviated)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    FuziError::OfflineMetadataMiss {
                        cause: MetadataMissCause::Stale,
                        ..
                    }
                ),
                "{missing}: {err:?}"
            );
        }
    }
}
