//! [`OnlineMetadata`]: packuments from the registry over HTTPS, revalidated
//! through the metadata cache.
//!
//! Each request:
//!
//! - `GET <registry>/<name>` (the scope's `/` as `%2f`) on the shared client
//!   (`registry_http`: no redirects, timeouts, TLS policy), with npm's exact
//!   `Accept` for the document ([`Doctype::accept`]) and
//!   `Accept-Encoding: gzip`, set here by hand since the client decodes
//!   nothing;
//! - **header first**: `If-None-Match: <etag>` when the cache entry's header
//!   line ([`MetadataCache::lookup_header`]) carries one, read without its
//!   body. A `304` then reads, checks, and parses the cached body; a body
//!   that fails its check there, or an entry no longer carrying the `ETag`
//!   sent (another run replaced it meanwhile), is refetched
//!   unconditionally, once; a `200`
//!   replaces the entry without the cached body ever being read. An absent
//!   or corrupt header, and every [`refetch`](PackumentSource::refetch),
//!   asks unconditionally;
//! - the body read into a buffer capped at the document's size
//!   ([`Doctype::max_size`]) as it streams (`Content-Length` is only a hint),
//!   then, when `Content-Encoding: gzip`, decoded under the same cap counted
//!   on the *decoded* bytes, so a small bomb can't inflate past it. Never
//!   `.json()`: the bytes are parsed once, checked ([`Packument::from_json`]),
//!   and only then cached.
//!
//! A per-version document (`GET <registry>/<name>/<version>`,
//! [`PackumentSource::version_document`]) is fetched only when no valid
//! entry is cached: it is immutable once published, so a cached one is
//! never revalidated. It is held to the package document's integrity for
//! the version: a fetched one that differs is refused before it is cached,
//! and a cached one that differs is corrupt, so fetched again. It asks with
//! the full document's `Accept`, under [`MAX_VERSION_DOCUMENT_SIZE`].
//!
//! Cache reads, gzip decoding, parsing, and cache writes run on tokio's
//! blocking pool (`spawn_blocking`), never on the runtime's own threads: a
//! large document takes tens of milliseconds to parse.
//!
//! Status classes are the tarball source's (`registry_http::StatusClass`):
//! `404` is [`FuziError::PackageNotFound`] (for a per-version document,
//! [`FuziError::VersionNotFound`]), any other 3xx and 4xx (but `408` /
//! `429`) a permanent failure, `408` / `429` / 5xx a transient one; a
//! rejected certificate and a client that can't be built keep their existing
//! kinds (`tls_certificate`, `unsupported_cpu`, `http_client`).

use std::convert::Infallible;
use std::io::Read as _;

use reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, ETAG, HeaderValue, IF_NONE_MATCH,
};

use fuz_package::{FetchError, PackageError};

use super::cache::{CacheLookup, MetadataCache};
use super::endpoint::Registry;
use super::name::PackageName;
use super::packument::{
    ACCEPT_FULL, Doctype, MAX_VERSION_DOCUMENT_SIZE, Packument, VersionDocument,
};
use super::source::PackumentSource;
use crate::FuziError;
use crate::registry_http::{StatusClass, classify_send_error, shared_client, status_class};
use crate::semver::NpmVersion;

/// Packuments from the registry, through the metadata cache.
#[derive(Debug, Clone)]
pub struct OnlineMetadata {
    registry: Registry,
    cache: MetadataCache,
    /// A test's tiny cap in place of [`Doctype::max_size`].
    max_size_override: Option<u64>,
}

/// What a `GET` answered.
enum Answer {
    /// `304`, to a conditional request.
    NotModified,
    /// A `200`'s decoded body, and its `ETag`.
    Body { body: Vec<u8>, etag: Option<String> },
}

impl OnlineMetadata {
    /// Read npm's public registry ([`Registry::npmjs`]) through `cache`, and
    /// sweep the stale temps a crashed run left in its directory. The HTTPS
    /// client is built at the first request, not here.
    #[must_use]
    pub fn new(cache: MetadataCache) -> Self {
        cache.sweep_stale_temps(&Registry::npmjs());
        Self {
            registry: Registry::npmjs(),
            cache,
            max_size_override: None,
        }
    }

    /// A source on an unchecked (loopback, plain `http`) registry, with an
    /// optional cap override.
    #[cfg(test)]
    pub(crate) const fn for_tests(
        registry: Registry,
        cache: MetadataCache,
        max_size_override: Option<u64>,
    ) -> Self {
        Self {
            registry,
            cache,
            max_size_override,
        }
    }

    /// The registry this source reads.
    #[must_use]
    pub const fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The cache it revalidates through.
    #[must_use]
    pub const fn cache(&self) -> &MetadataCache {
        &self.cache
    }

    fn max_size(&self, cap: u64) -> u64 {
        self.max_size_override.unwrap_or(cap)
    }

    /// `name`'s `doctype` document: conditional on `etag`, the cached body
    /// on a `304` (refetched unconditionally once if that body fails its
    /// check).
    async fn fetch(
        &self,
        name: &PackageName,
        doctype: Doctype,
        mut etag: Option<String>,
    ) -> Result<Packument, FuziError> {
        let url = self.registry.packument_url(name);
        loop {
            let sent = etag.take();
            let conditional = sent.is_some();
            match self
                .get(
                    name,
                    &url,
                    doctype.accept(),
                    doctype.max_size(),
                    sent.clone(),
                )
                .await?
            {
                Answer::NotModified if conditional => {
                    let (cache, registry, owned) =
                        (self.cache.clone(), self.registry.clone(), name.clone());
                    let lookup =
                        blocking(move || cache.lookup(&registry, &owned, doctype)).await??;
                    match lookup {
                        // The 304 answers the ETag sent: only the entry that
                        // still carries it is the document it vouches for.
                        CacheLookup::Hit(hit) if hit.etag == sent => return Ok(hit.packument),
                        // The body went bad (or went, or another run replaced
                        // it) behind its header: ask again unconditionally,
                        // which never loops, since an unconditional 304 is
                        // refused below.
                        CacheLookup::Hit(_) | CacheLookup::Absent | CacheLookup::Corrupt { .. } => {
                        }
                    }
                }
                Answer::NotModified => {
                    return Err(FuziError::MetadataFetchPermanent {
                        name: name.to_string(),
                        reason: format!("{url}: HTTP 304 to an unconditional request"),
                    });
                }
                Answer::Body { body, etag } => {
                    let (cache, registry, owned) =
                        (self.cache.clone(), self.registry.clone(), name.clone());
                    return blocking(move || {
                        let packument = Packument::from_json(&body, &owned).map_err(|detail| {
                            FuziError::PackumentMalformed {
                                name: owned.to_string(),
                                detail,
                            }
                        })?;
                        cache.store(&registry, &owned, doctype, etag.as_deref(), &body)?;
                        Ok(packument)
                    })
                    .await?;
                }
            }
        }
    }

    /// One `GET` of `url`, conditional when `etag` is given, its body read
    /// under `cap` (or the test override) and decoded.
    async fn get(
        &self,
        name: &PackageName,
        url: &str,
        accept: &'static str,
        cap: u64,
        etag: Option<String>,
    ) -> Result<Answer, FuziError> {
        let client = shared_client()?;
        let mut request = client
            .get(url)
            .header(ACCEPT, accept)
            .header(ACCEPT_ENCODING, "gzip");
        let etag = etag.and_then(|etag| HeaderValue::from_str(&etag).ok());
        let conditional = etag.is_some();
        if let Some(etag) = etag {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let mut response = request
            .send()
            .await
            .map_err(|e| fetch_failure(name, classify_send_error(url, &e)))?;

        let status = response.status();
        let transient = |reason: String| FuziError::MetadataFetch {
            name: name.to_string(),
            reason,
        };
        let permanent = |reason: String| FuziError::MetadataFetchPermanent {
            name: name.to_string(),
            reason,
        };
        match status_class(status) {
            StatusClass::Success => {}
            // Only a request that sent `If-None-Match` takes a 304.
            StatusClass::NotModified if conditional => return Ok(Answer::NotModified),
            StatusClass::NotModified | StatusClass::Redirect => {
                return Err(permanent(format!(
                    "{url}: registry redirected (HTTP {status}); fuzi reads the registry's metadata URL directly"
                )));
            }
            StatusClass::NotFound => {
                return Err(FuziError::PackageNotFound {
                    name: name.to_string(),
                });
            }
            StatusClass::Busy => {
                return Err(transient(format!(
                    "{url}: HTTP {status} — the registry asked fuzi to back off; re-run later"
                )));
            }
            StatusClass::Refused => {
                return Err(permanent(format!(
                    "{url}: HTTP {status} — the registry will not serve this package's metadata (fuzi sends no registry credentials)"
                )));
            }
            StatusClass::Unavailable => return Err(transient(format!("{url}: HTTP {status}"))),
        }

        let max = self.max_size(cap);
        let over_cap = |got: String| {
            permanent(format!(
                "{url}: the document is {got} bytes, over fuzi's {max}-byte cap"
            ))
        };
        if let Some(len) = response.content_length()
            && len > max
        {
            return Err(over_cap(len.to_string()));
        }
        let gzip = match response
            .headers()
            .get(CONTENT_ENCODING)
            .map(|v| v.to_str().unwrap_or_default().trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("" | "identity") => false,
            Some("gzip" | "x-gzip") => true,
            Some(other) => {
                return Err(permanent(format!(
                    "{url}: unsupported Content-Encoding {other:?} (fuzi asks for gzip)"
                )));
            }
        };
        let response_etag = response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let mut raw = Vec::new();
        loop {
            let chunk = response
                .chunk()
                .await
                .map_err(|e| transient(format!("stream read from {url} failed: {e}")))?;
            let Some(chunk) = chunk else { break };
            if raw.len() as u64 + chunk.len() as u64 > max {
                return Err(over_cap(format!("at least {}", raw.len() + chunk.len())));
            }
            raw.extend_from_slice(&chunk);
        }
        let body = if gzip {
            let (owned_name, owned_url) = (name.to_string(), url.to_string());
            blocking(move || {
                let mut decoded = Vec::new();
                flate2::read::GzDecoder::new(raw.as_slice())
                    .take(max + 1)
                    .read_to_end(&mut decoded)
                    .map_err(|e| FuziError::MetadataFetch {
                        name: owned_name.clone(),
                        reason: format!("{owned_url}: the gzip body did not decode: {e}"),
                    })?;
                if decoded.len() as u64 > max {
                    return Err(FuziError::MetadataFetchPermanent {
                        name: owned_name,
                        reason: format!(
                            "{owned_url}: the document is at least {} decoded bytes, over fuzi's {max}-byte cap",
                            decoded.len()
                        ),
                    });
                }
                Ok(decoded)
            })
            .await??
        } else {
            raw
        };
        Ok(Answer::Body {
            body,
            etag: response_etag,
        })
    }
}

impl PackumentSource for OnlineMetadata {
    async fn packument(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> Result<Packument, FuziError> {
        let (cache, registry, owned) = (self.cache.clone(), self.registry.clone(), name.clone());
        let etag = match blocking(move || cache.lookup_header(&registry, &owned, doctype)).await?? {
            CacheLookup::Hit(etag) => etag,
            // A corrupt entry is refetched unconditionally and replaced.
            CacheLookup::Absent | CacheLookup::Corrupt { .. } => None,
        };
        self.fetch(name, doctype, etag).await
    }

    async fn refetch(
        &self,
        name: &PackageName,
        doctype: Doctype,
        _missing: &str,
    ) -> Result<Packument, FuziError> {
        self.fetch(name, doctype, None).await
    }

    async fn version_document(
        &self,
        name: &PackageName,
        version: &NpmVersion,
        integrity: &str,
    ) -> Result<VersionDocument, FuziError> {
        let (cache, registry, owned, key, expected) = (
            self.cache.clone(),
            self.registry.clone(),
            name.clone(),
            version.clone(),
            integrity.to_string(),
        );
        // A corrupt entry (an integrity other than `integrity` included) is
        // fetched again, once, and replaced.
        if let CacheLookup::Hit(document) =
            blocking(move || cache.lookup_version(&registry, &owned, &key, &expected)).await??
        {
            return Ok(document);
        }
        let url = self.registry.version_url(name, version);
        let answer = self
            .get(name, &url, ACCEPT_FULL, MAX_VERSION_DOCUMENT_SIZE, None)
            .await
            .map_err(|e| match e {
                // The package is there (its document listed the version);
                // the version's own document is not.
                FuziError::PackageNotFound { name } => FuziError::VersionNotFound {
                    name,
                    version: version.to_string(),
                },
                other => other,
            })?;
        let Answer::Body { body, .. } = answer else {
            // `get` answers 304 only to a conditional request.
            return Err(FuziError::MetadataFetchPermanent {
                name: name.to_string(),
                reason: format!("{url}: HTTP 304 to an unconditional request"),
            });
        };
        let (cache, registry, owned, key, expected) = (
            self.cache.clone(),
            self.registry.clone(),
            name.clone(),
            version.clone(),
            integrity.to_string(),
        );
        // Checked before it is stored: a mismatch is never cached.
        blocking(move || {
            let document =
                VersionDocument::from_json(&body, &owned, &key, &expected).map_err(|detail| {
                    FuziError::PackumentMalformed {
                        name: owned.to_string(),
                        detail,
                    }
                })?;
            cache.store_version(&registry, &owned, &key, &body)?;
            Ok(document)
        })
        .await?
    }
}

/// Run `work` on tokio's blocking pool. A task that fails to join (it
/// panicked, under a test's unwind profile) is an I/O failure of the cache.
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, FuziError> {
    tokio::task::spawn_blocking(work).await.map_err(|e| {
        PackageError::Io {
            what: "run npm metadata cache work",
            source: std::io::Error::other(e),
        }
        .into()
    })
}

/// A send failure (no response) as the error of its kind.
fn fetch_failure(name: &PackageName, error: FetchError<Infallible>) -> FuziError {
    match error {
        FetchError::TlsCertificate { host, reason } => {
            PackageError::TlsCertificate { host, reason }.into()
        }
        FetchError::Permanent(reason) => FuziError::MetadataFetchPermanent {
            name: name.to_string(),
            reason,
        },
        FetchError::Io { what, source } => PackageError::Io { what, source }.into(),
        FetchError::ClientInit(never) => match never {},
        other @ (FetchError::Transport(_) | FetchError::TooLarge { .. }) => {
            FuziError::MetadataFetch {
                name: name.to_string(),
                reason: other.to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MetadataMissCause;
    use crate::registry::source::OfflineMetadata;
    use std::fmt::Write as _;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    /// A loopback registry answering each connection with the next scripted
    /// response, and recording each request head (lowercased).
    struct Server {
        base: String,
        heads: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        async fn start(responses: Vec<Vec<u8>>) -> Self {
            Self::start_with_hook(responses, None).await
        }

        /// As [`Server::start`], running `hook` once the first request head
        /// is read and before its response is written.
        async fn start_with_hook(
            responses: Vec<Vec<u8>>,
            mut hook: Option<Box<dyn FnOnce() + Send>>,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let heads = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&heads);
            tokio::spawn(async move {
                for response in responses {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    recorded
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).to_lowercase());
                    if let Some(hook) = hook.take() {
                        hook();
                    }
                    let _ = sock.write_all(&response).await;
                    let _ = sock.flush().await;
                }
            });
            Self {
                base: format!("http://{addr}/"),
                heads,
            }
        }

        fn heads(&self) -> Vec<String> {
            self.heads.lock().unwrap().clone()
        }
    }

    fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\n");
        for (k, v) in headers {
            write!(out, "{k}: {v}\r\n").unwrap();
        }
        write!(
            out,
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        let mut out = out.into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, bytes).unwrap();
        gz.finish().unwrap()
    }

    fn doc(name: &str, versions: &[&str]) -> Vec<u8> {
        let versions: Vec<String> = versions
            .iter()
            .map(|v| {
                format!(
                    r#""{v}":{{"version":"{v}","dist":{{"tarball":"https://registry.npmjs.org/{name}/-/x-{v}.tgz"}}}}"#
                )
            })
            .collect();
        format!(
            r#"{{"name":"{name}","modified":"2026-01-01T00:00:00.000Z","versions":{{{}}}}}"#,
            versions.join(",")
        )
        .into_bytes()
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        server: Server,
        source: OnlineMetadata,
    }

    async fn fixture(responses: Vec<Vec<u8>>, cap: Option<u64>) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let server = Server::start(responses).await;
        let source = OnlineMetadata::for_tests(
            Registry::unchecked_for_tests(&server.base),
            MetadataCache::at(dir.path().join("npm-meta")),
            cap,
        );
        Fixture {
            _dir: dir,
            server,
            source,
        }
    }

    fn name(raw: &str) -> PackageName {
        PackageName::parse(raw).unwrap()
    }

    #[tokio::test]
    async fn a_200_sends_npms_headers_and_is_cached() {
        let body = doc("@scope/pkg", &["1.0.0"]);
        let f = fixture(vec![response("200 OK", &[("ETag", "\"v1\"")], &body)], None).await;
        let n = name("@scope/pkg");
        let p = f.source.packument(&n, Doctype::Abbreviated).await.unwrap();
        assert!(p.versions.contains_key("1.0.0"));
        let heads = f.server.heads();
        let head = &heads[0];
        assert!(head.starts_with("get /@scope%2fpkg http/1.1\r\n"), "{head}");
        assert!(
            head.contains(
                "\r\naccept: application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*\r\n"
            ),
            "{head}"
        );
        assert!(head.contains("\r\naccept-encoding: gzip\r\n"), "{head}");
        assert!(!head.contains("if-none-match"), "{head}");
        assert!(head.contains("user-agent: fuzi/"), "{head}");
        // Cached, with the ETag, readable offline.
        let CacheLookup::Hit(hit) = f
            .source
            .cache()
            .lookup(f.source.registry(), &n, Doctype::Abbreviated)
            .unwrap()
        else {
            panic!("not cached");
        };
        assert_eq!(hit.etag.as_deref(), Some("\"v1\""));
        let offline =
            OfflineMetadata::for_tests(f.source.registry().clone(), f.source.cache().clone());
        assert!(offline.packument(&n, Doctype::Abbreviated).await.is_ok());
    }

    #[tokio::test]
    async fn the_full_document_asks_for_application_json() {
        let f = fixture(vec![response("200 OK", &[], &doc("a", &["1.0.0"]))], None).await;
        f.source.packument(&name("a"), Doctype::Full).await.unwrap();
        assert!(f.server.heads()[0].contains("\r\naccept: application/json\r\n"));
    }

    #[tokio::test]
    async fn a_304_reuses_the_cached_body() {
        let body = doc("a", &["1.0.0"]);
        let f = fixture(
            vec![
                response("200 OK", &[("ETag", "W/\"abc\"")], &body),
                response("304 Not Modified", &[("ETag", "W/\"abc\"")], b""),
            ],
            None,
        )
        .await;
        let n = name("a");
        f.source.packument(&n, Doctype::Abbreviated).await.unwrap();
        let path = f
            .source
            .cache()
            .entry_path(f.source.registry(), &n, Doctype::Abbreviated);
        let before = std::fs::read(&path).unwrap();
        let p = f.source.packument(&n, Doctype::Abbreviated).await.unwrap();
        assert!(p.versions.contains_key("1.0.0"));
        let heads = f.server.heads();
        assert!(
            heads[1].contains("\r\nif-none-match: w/\"abc\"\r\n"),
            "{}",
            heads[1]
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn a_refetch_is_unconditional_and_replaces_the_entry() {
        let f = fixture(
            vec![
                response("200 OK", &[("ETag", "\"1\"")], &doc("a", &["1.0.0"])),
                response(
                    "200 OK",
                    &[("ETag", "\"2\"")],
                    &doc("a", &["1.0.0", "1.1.0"]),
                ),
            ],
            None,
        )
        .await;
        let n = name("a");
        f.source.packument(&n, Doctype::Abbreviated).await.unwrap();
        let p = f
            .source
            .refetch(&n, Doctype::Abbreviated, "1.1.0")
            .await
            .unwrap();
        assert!(p.versions.contains_key("1.1.0"));
        assert!(!f.server.heads()[1].contains("if-none-match"));
        let CacheLookup::Hit(hit) = f
            .source
            .cache()
            .lookup(f.source.registry(), &n, Doctype::Abbreviated)
            .unwrap()
        else {
            panic!("not cached");
        };
        assert_eq!(hit.etag.as_deref(), Some("\"2\""));
    }

    #[tokio::test]
    async fn a_gzip_body_is_decoded_and_cached_decoded() {
        let body = doc("a", &["1.0.0"]);
        let f = fixture(
            vec![response(
                "200 OK",
                &[("Content-Encoding", "gzip")],
                &gzip(&body),
            )],
            None,
        )
        .await;
        let n = name("a");
        f.source.packument(&n, Doctype::Abbreviated).await.unwrap();
        let raw = std::fs::read(f.source.cache().entry_path(
            f.source.registry(),
            &n,
            Doctype::Abbreviated,
        ))
        .unwrap();
        assert!(raw.ends_with(&body));
    }

    #[tokio::test]
    async fn a_gzip_bomb_is_refused_on_its_decoded_size() {
        // ~1 KiB on the wire, 1 MiB decoded, against a 64 KiB cap.
        let bomb = gzip(&vec![b' '; 1 << 20]);
        assert!(bomb.len() < 4096);
        let f = fixture(
            vec![response("200 OK", &[("Content-Encoding", "gzip")], &bomb)],
            Some(64 * 1024),
        )
        .await;
        let n = name("a");
        let err = f
            .source
            .packument(&n, Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "fetch_permanent", "{err}");
        // Refused at the cap plus one decoded byte, not after inflating it all.
        assert!(
            err.to_string()
                .contains(&format!("at least {} decoded", 64 * 1024 + 1)),
            "{err}"
        );
        assert!(
            !f.source
                .cache()
                .entry_path(f.source.registry(), &n, Doctype::Abbreviated)
                .exists()
        );
    }

    #[tokio::test]
    async fn an_oversize_body_is_refused_by_hint_and_by_count() {
        let body = doc("a", &["1.0.0"]);
        let cap = Some(body.len() as u64 - 1);
        let f = fixture(vec![response("200 OK", &[], &body)], cap).await;
        let err = f
            .source
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "fetch_permanent", "{err}");
        // Refused on the `Content-Length` hint, before reading the body.
        assert!(
            err.to_string()
                .contains(&format!("the document is {} bytes", body.len())),
            "{err}"
        );
        // No Content-Length: only the streaming count stands guard.
        let mut close_delimited = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        close_delimited.extend_from_slice(&body);
        let f = fixture(vec![close_delimited], cap).await;
        let err = f
            .source
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "fetch_permanent", "{err}");
        assert!(err.to_string().contains("at least"), "{err}");
    }

    #[tokio::test]
    async fn status_classes() {
        for (status, kind) in [
            ("404 Not Found", "package_not_found"),
            ("429 Too Many Requests", "fetch"),
            ("408 Request Timeout", "fetch"),
            ("500 Internal Server Error", "fetch"),
            ("503 Service Unavailable", "fetch"),
            ("403 Forbidden", "fetch_permanent"),
            ("401 Unauthorized", "fetch_permanent"),
            ("301 Moved Permanently", "fetch_permanent"),
            ("302 Found", "fetch_permanent"),
            // Unconditional: a 304 nobody asked for is a redirect.
            ("304 Not Modified", "fetch_permanent"),
        ] {
            let f = fixture(
                vec![response(
                    status,
                    &[("Location", "https://evil.example/")],
                    b"",
                )],
                None,
            )
            .await;
            let err = f
                .source
                .packument(&name("a"), Doctype::Abbreviated)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), kind, "{status}: {err}");
        }
        let f = fixture(vec![response("404 Not Found", &[], b"")], None).await;
        let err = f
            .source
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "a is not in the registry");
        assert_eq!(err.exit_code(), 65);
    }

    #[tokio::test]
    async fn a_refused_connection_is_transient() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        drop(listener);
        let dir = tempfile::tempdir().unwrap();
        let source = OnlineMetadata::for_tests(
            Registry::unchecked_for_tests(&base),
            MetadataCache::at(dir.path().to_path_buf()),
            None,
        );
        let err = source
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "fetch", "{err}");
        assert_eq!(err.exit_code(), 75);
    }

    #[tokio::test]
    async fn an_unknown_content_encoding_is_refused() {
        let f = fixture(
            vec![response("200 OK", &[("Content-Encoding", "br")], b"xx")],
            None,
        )
        .await;
        let err = f
            .source
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "fetch_permanent", "{err}");
    }

    #[tokio::test]
    async fn a_malformed_document_is_refused_and_not_cached() {
        let f = fixture(
            vec![response("200 OK", &[], &doc("someone-else", &["1.0.0"]))],
            None,
        )
        .await;
        let n = name("a");
        let err = f
            .source
            .packument(&n, Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "packument_malformed");
        assert!(
            err.to_string()
                .starts_with("the registry's metadata for a is malformed: "),
            "{err}"
        );
        assert!(
            !f.source
                .cache()
                .entry_path(f.source.registry(), &n, Doctype::Abbreviated)
                .exists()
        );
    }

    /// Store `body` as the entry of `a`'s abbreviated document with `etag`,
    /// then flip its last byte: the header still reads, the body fails its
    /// blake3.
    fn corrupt_body(f: &Fixture, body: &[u8]) -> std::path::PathBuf {
        let n = name("a");
        f.source
            .cache()
            .store(
                f.source.registry(),
                &n,
                Doctype::Abbreviated,
                Some("\"1\""),
                body,
            )
            .unwrap();
        let path = f
            .source
            .cache()
            .entry_path(f.source.registry(), &n, Doctype::Abbreviated);
        let mut raw = std::fs::read(&path).unwrap();
        *raw.last_mut().unwrap() = b' ';
        std::fs::write(&path, &raw).unwrap();
        path
    }

    #[tokio::test]
    async fn a_corrupt_entry_heals_online_and_misses_offline() {
        let body = doc("a", &["1.0.0"]);
        let f = fixture(vec![response("200 OK", &[("ETag", "\"2\"")], &body)], None).await;
        corrupt_body(&f, &body);
        let n = name("a");

        let offline =
            OfflineMetadata::for_tests(f.source.registry().clone(), f.source.cache().clone());
        let err = offline
            .packument(&n, Doctype::Abbreviated)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                FuziError::OfflineMetadataMiss {
                    cause: MetadataMissCause::Corrupt,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "the cached metadata for a failed its check (re-run without --offline to replace it)"
        );

        // Online, header first: the header still names this document, so
        // the request is conditional; the 200 replaces the entry without
        // the corrupt body ever being read (no corrupt error).
        f.source.packument(&n, Doctype::Abbreviated).await.unwrap();
        assert!(f.server.heads()[0].contains("\r\nif-none-match: \"1\"\r\n"));
        assert!(offline.packument(&n, Doctype::Abbreviated).await.is_ok());
    }

    #[tokio::test]
    async fn a_304_over_a_corrupt_body_refetches_unconditionally() {
        // The ETag must not earn a 304 for bytes fuzi no longer has: the
        // body read after the 304 fails its check, and the one refetch asks
        // with no `If-None-Match`.
        let body = doc("a", &["1.0.0"]);
        let f = fixture(
            vec![
                response("304 Not Modified", &[("ETag", "\"1\"")], b""),
                response("200 OK", &[("ETag", "\"2\"")], &body),
            ],
            None,
        )
        .await;
        corrupt_body(&f, &body);
        let p = f
            .source
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap();
        assert!(p.versions.contains_key("1.0.0"));
        let heads = f.server.heads();
        assert!(heads[0].contains("if-none-match"), "{}", heads[0]);
        assert!(!heads[1].contains("if-none-match"), "{}", heads[1]);
    }

    #[tokio::test]
    async fn a_corrupt_header_asks_unconditionally() {
        let body = doc("a", &["1.0.0"]);
        let f = fixture(vec![response("200 OK", &[], &body)], None).await;
        let path = corrupt_body(&f, &body);
        let raw = std::fs::read(&path).unwrap();
        let mut garbled = b"{\"x\":1}".to_vec();
        garbled.extend_from_slice(&raw[raw.iter().position(|&b| b == b'\n').unwrap()..]);
        std::fs::write(&path, garbled).unwrap();
        f.source
            .packument(&name("a"), Doctype::Abbreviated)
            .await
            .unwrap();
        assert!(!f.server.heads()[0].contains("if-none-match"));
    }

    #[tokio::test]
    async fn a_304_for_an_entry_replaced_meanwhile_asks_again() {
        // Another run replaces the entry between this run's header read and
        // the registry's 304: the 304 vouches for the ETag sent, not for the
        // entry now cached, so the run asks again unconditionally.
        let dir = tempfile::tempdir().unwrap();
        let cache = MetadataCache::at(dir.path().join("npm-meta"));
        let n = name("a");
        let (old, replaced) = (doc("a", &["1.0.0"]), doc("a", &["1.0.0", "2.0.0"]));
        let fresh = doc("a", &["1.0.0", "3.0.0"]);
        // The registry's base is known only once the server is bound.
        let bound: Arc<Mutex<Option<Registry>>> = Arc::default();
        let server = {
            let (cache, bound, n) = (cache.clone(), Arc::clone(&bound), n.clone());
            let hook = move || {
                let registry = bound.lock().unwrap().clone().unwrap();
                cache
                    .store(
                        &registry,
                        &n,
                        Doctype::Abbreviated,
                        Some("\"2\""),
                        &replaced,
                    )
                    .unwrap();
            };
            Server::start_with_hook(
                vec![
                    response("304 Not Modified", &[("ETag", "\"1\"")], b""),
                    response("200 OK", &[("ETag", "\"3\"")], &fresh),
                ],
                Some(Box::new(hook)),
            )
            .await
        };
        let source = OnlineMetadata::for_tests(
            Registry::unchecked_for_tests(&server.base),
            cache.clone(),
            None,
        );
        *bound.lock().unwrap() = Some(source.registry().clone());
        cache
            .store(
                source.registry(),
                &n,
                Doctype::Abbreviated,
                Some("\"1\""),
                &old,
            )
            .unwrap();
        let p = source.packument(&n, Doctype::Abbreviated).await.unwrap();
        assert!(p.versions.contains_key("3.0.0"), "{:?}", p.versions.keys());
        let heads = server.heads();
        assert!(heads[0].contains("if-none-match: \"1\""), "{}", heads[0]);
        assert!(!heads[1].contains("if-none-match"), "{}", heads[1]);
    }

    const SHA: &str = "sha512-2YU/U7NOZETqZwyug2CM/tGF361yMEq6XwRvs1pArKGUixpLTbPKUN8oFuDi26Vtzj0QDuullT3NEAuRW4j0FQ==";

    fn version(text: &str) -> NpmVersion {
        NpmVersion::parse(text).unwrap()
    }

    fn version_body(name: &str, v: &str, integrity: &str) -> Vec<u8> {
        format!(
            r#"{{"name":"{name}","version":"{v}","libc":["musl"],"dist":{{"tarball":"https://registry.npmjs.org/{name}/-/x-{v}.tgz","integrity":"{integrity}"}}}}"#
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn a_version_document_is_fetched_once_and_cached_for_good() {
        let body = version_body("@s/a", "1.0.0", SHA);
        let f = fixture(vec![response("200 OK", &[("ETag", "\"v\"")], &body)], None).await;
        let (n, one) = (name("@s/a"), version("1.0.0"));
        let d = f.source.version_document(&n, &one, SHA).await.unwrap();
        assert_eq!(d.meta.libc, vec![Some("musl".to_string())]);
        let heads = f.server.heads();
        assert!(
            heads[0].starts_with("get /@s%2fa/1.0.0 http/1.1\r\n"),
            "{}",
            heads[0]
        );
        assert!(
            heads[0].contains("\r\naccept: application/json\r\n"),
            "{}",
            heads[0]
        );
        // Cached: a second ask makes no request (the server has no second
        // response to give), and offline reads it.
        f.source.version_document(&n, &one, SHA).await.unwrap();
        assert_eq!(f.server.heads().len(), 1);
        let offline =
            OfflineMetadata::for_tests(f.source.registry().clone(), f.source.cache().clone());
        assert!(offline.version_document(&n, &one, SHA).await.is_ok());
        let err = offline
            .version_document(&n, &version("2.0.0"), SHA)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "offline_metadata_miss");
        // Held to another integrity, the cached entry is corrupt offline.
        let err = offline
            .version_document(&n, &one, "sha512-other")
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                FuziError::OfflineMetadataMiss {
                    cause: MetadataMissCause::Corrupt,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn a_version_document_with_another_integrity_is_never_cached() {
        let f = fixture(
            vec![response(
                "200 OK",
                &[],
                &version_body("a", "1.0.0", "sha512-other"),
            )],
            None,
        )
        .await;
        let (n, one) = (name("a"), version("1.0.0"));
        let err = f.source.version_document(&n, &one, SHA).await.unwrap_err();
        assert_eq!(err.kind(), "packument_malformed", "{err}");
        assert_eq!(
            err.to_string(),
            "the registry's metadata for a is malformed: the version document's integrity differs from the package document's"
        );
        assert!(
            !f.source
                .cache()
                .version_entry_path(f.source.registry(), &n, &one)
                .exists()
        );
    }

    #[tokio::test]
    async fn a_cached_version_document_with_another_integrity_is_fetched_again_once() {
        let (n, one) = (name("a"), version("1.0.0"));
        // Healed: the one fetch brings the matching document, which replaces
        // the entry.
        let f = fixture(
            vec![response("200 OK", &[], &version_body("a", "1.0.0", SHA))],
            None,
        )
        .await;
        f.source
            .cache()
            .store_version(
                f.source.registry(),
                &n,
                &one,
                &version_body("a", "1.0.0", "sha512-other"),
            )
            .unwrap();
        f.source.version_document(&n, &one, SHA).await.unwrap();
        assert_eq!(f.server.heads().len(), 1);
        let offline =
            OfflineMetadata::for_tests(f.source.registry().clone(), f.source.cache().clone());
        assert!(offline.version_document(&n, &one, SHA).await.is_ok());
        // Still differing after the fetch: refused, and the entry left as is.
        let f = fixture(
            vec![response(
                "200 OK",
                &[],
                &version_body("a", "1.0.0", "sha512-other"),
            )],
            None,
        )
        .await;
        f.source
            .cache()
            .store_version(
                f.source.registry(),
                &n,
                &one,
                &version_body("a", "1.0.0", "sha512-other"),
            )
            .unwrap();
        let err = f.source.version_document(&n, &one, SHA).await.unwrap_err();
        assert_eq!(err.kind(), "packument_malformed", "{err}");
        assert_eq!(f.server.heads().len(), 1);
    }

    #[tokio::test]
    async fn a_missing_or_wrong_version_document_is_refused() {
        let (n, one) = (name("a"), version("1.0.0"));
        let f = fixture(vec![response("404 Not Found", &[], b"")], None).await;
        let err = f.source.version_document(&n, &one, SHA).await.unwrap_err();
        assert_eq!(err.kind(), "version_not_found", "{err}");
        let f = fixture(
            vec![response("200 OK", &[], &version_body("a", "1.0.1", SHA))],
            None,
        )
        .await;
        let err = f.source.version_document(&n, &one, SHA).await.unwrap_err();
        assert_eq!(err.kind(), "packument_malformed", "{err}");
        assert!(
            !f.source
                .cache()
                .version_entry_path(f.source.registry(), &n, &one)
                .exists()
        );
    }
}
