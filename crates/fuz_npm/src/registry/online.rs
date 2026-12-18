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
//! - `If-None-Match: <etag>` when a valid cache entry has one — a `304` then
//!   reuses the cached body. A corrupt or absent entry, and every
//!   [`refetch`](PackumentSource::refetch), asks unconditionally;
//! - the body read into a buffer capped at the document's size
//!   ([`Doctype::max_size`]) as it streams (`Content-Length` is only a hint),
//!   then, when `Content-Encoding: gzip`, decoded under the same cap counted
//!   on the *decoded* bytes, so a small bomb can't inflate past it. Never
//!   `.json()`: the bytes are parsed once, checked ([`Packument::from_json`]),
//!   and only then cached.
//!
//! Status classes are the tarball source's (`registry_http::StatusClass`):
//! `404` is [`FuziError::PackageNotFound`], any other 3xx and 4xx (but `408` /
//! `429`) a permanent failure, `408` / `429` / 5xx a transient one; a
//! rejected certificate and a client that can't be built keep their existing
//! kinds (`tls_certificate`, `unsupported_cpu`, `http_client`).

use std::convert::Infallible;
use std::io::Read as _;

use reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, ETAG, HeaderValue, IF_NONE_MATCH,
};

use fuz_package::{FetchError, PackageError};

use super::cache::{CacheLookup, CachedPackument, MetadataCache};
use super::endpoint::Registry;
use super::name::PackageName;
use super::packument::{Doctype, Packument};
use super::source::PackumentSource;
use crate::FuziError;
use crate::registry_http::{StatusClass, classify_send_error, shared_client, status_class};

/// Packuments from the registry, through the metadata cache.
#[derive(Debug, Clone)]
pub struct OnlineMetadata {
    registry: Registry,
    cache: MetadataCache,
    /// A test's tiny cap in place of [`Doctype::max_size`].
    max_size_override: Option<u64>,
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

    fn max_size(&self, doctype: Doctype) -> u64 {
        self.max_size_override.unwrap_or_else(|| doctype.max_size())
    }

    /// One request; `cached` supplies the `ETag` and the 304 answer.
    async fn fetch(
        &self,
        name: &PackageName,
        doctype: Doctype,
        cached: Option<CachedPackument>,
    ) -> Result<Packument, FuziError> {
        let url = self.registry.packument_url(name);
        let client = shared_client()?;
        let mut request = client
            .get(&url)
            .header(ACCEPT, doctype.accept())
            .header(ACCEPT_ENCODING, "gzip");
        let etag = cached
            .as_ref()
            .and_then(|c| c.etag.as_deref())
            .and_then(|etag| HeaderValue::from_str(etag).ok());
        let conditional = etag.is_some();
        if let Some(etag) = etag {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let mut response = request
            .send()
            .await
            .map_err(|e| fetch_failure(name, classify_send_error(&url, &e)))?;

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
            // Only a request that sent `If-None-Match` carries a `cached`.
            StatusClass::NotModified if conditional => {
                return cached.map(|c| c.packument).ok_or_else(|| {
                    permanent(format!("{url}: HTTP {status} to an unconditional request"))
                });
            }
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

        let max = self.max_size(doctype);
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
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(raw.as_slice())
                .take(max + 1)
                .read_to_end(&mut decoded)
                .map_err(|e| transient(format!("{url}: the gzip body did not decode: {e}")))?;
            if decoded.len() as u64 > max {
                return Err(over_cap(format!("at least {} decoded", decoded.len())));
            }
            decoded
        } else {
            raw
        };

        let packument =
            Packument::from_json(&body, name).map_err(|detail| FuziError::PackumentMalformed {
                name: name.to_string(),
                detail,
            })?;
        self.cache.store(
            &self.registry,
            name,
            doctype,
            response_etag.as_deref(),
            &body,
        )?;
        Ok(packument)
    }
}

impl PackumentSource for OnlineMetadata {
    async fn packument(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> Result<Packument, FuziError> {
        let cached = match self.cache.lookup(&self.registry, name, doctype)? {
            CacheLookup::Hit(hit) => Some(hit),
            // A corrupt entry is refetched unconditionally and replaced.
            CacheLookup::Absent | CacheLookup::Corrupt { .. } => None,
        };
        self.fetch(name, doctype, cached).await
    }

    async fn refetch(&self, name: &PackageName, doctype: Doctype) -> Result<Packument, FuziError> {
        self.fetch(name, doctype, None).await
    }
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
        let p = f.source.refetch(&n, Doctype::Abbreviated).await.unwrap();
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

    #[tokio::test]
    async fn a_corrupt_entry_heals_online_and_misses_offline() {
        let body = doc("a", &["1.0.0"]);
        let f = fixture(
            vec![
                response("200 OK", &[("ETag", "\"1\"")], &body),
                response("200 OK", &[("ETag", "\"2\"")], &body),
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
        let mut raw = std::fs::read(&path).unwrap();
        *raw.last_mut().unwrap() = b' ';
        std::fs::write(&path, &raw).unwrap();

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

        // Online: refetched with no `If-None-Match` (the corrupt entry's ETag
        // must not earn a 304 for bytes fuzi no longer has), and replaced.
        f.source.packument(&n, Doctype::Abbreviated).await.unwrap();
        assert!(!f.server.heads()[1].contains("if-none-match"));
        assert!(offline.packument(&n, Doctype::Abbreviated).await.is_ok());
    }
}
