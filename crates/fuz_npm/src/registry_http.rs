//! The one HTTPS client fuzi talks to a registry with, and the response
//! classes both of its callers share: the tarball source
//! ([`NpmTarballSource`](crate::NpmTarballSource)) and the metadata client
//! ([`OnlineMetadata`](crate::OnlineMetadata)).
//!
//! The client is built once per process, at its first use
//! ([`shared_client`]), so a run the caches satisfy never builds it, and every
//! request after the first reuses its connection pool within a runtime. One
//! policy covers both callers:
//!
//! - **No redirects** ([`redirect::Policy::none`]). fuzi contacts exactly the
//!   URL it checked against the `https`-only and internal-host policy
//!   (`resolved.rs`); following a 3xx could leave it (downgrade to `http`,
//!   or reach an internal or metadata host). A 3xx is a permanent failure
//!   that says so.
//! - **Timeouts**: a connect timeout and an idle (between-chunk) read timeout,
//!   no overall cap, so a large but steady body completes and a stalled one
//!   doesn't hang.
//! - **No transfer decoding.** The workspace `reqwest` has no `gzip` /
//!   `brotli` / `deflate` feature, so the client neither advertises an
//!   `Accept-Encoding` nor decodes one: a tarball's sha512 is over the bytes
//!   as served, and the metadata client asks for gzip itself and decodes it
//!   under its own cap.
//! - **TLS** through `fuz_sys::tls`'s provider, installed by
//!   [`fuz_sys::tls::ensure_crypto_provider`] before the build; a CPU that
//!   provider can't run on is [`ClientInitError::UnsupportedCpu`].

use std::sync::OnceLock;
use std::time::Duration;

use reqwest::{StatusCode, redirect};

use fuz_package::FetchError;

/// Connection-establishment timeout — a registry that won't connect promptly is
/// down/unreachable; fail fast rather than hang.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Idle (between-chunk) read timeout — kills a slow-loris / stalled stream
/// without penalizing a large-but-steady download (so there is *no* overall cap).
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The HTTPS client fuzi fetches from the registry with could not be built —
/// a deterministic failure of this machine, the same on every run.
///
/// [`LazySource`](fuz_package::LazySource) builds the tarball source at the
/// first download and returns this to every fetch as
/// [`FetchError::ClientInit`], which the fetch phase never collects: it aborts
/// as [`FuziError::UnsupportedCpu`](crate::FuziError::UnsupportedCpu) or
/// [`FuziError::HttpClient`](crate::FuziError::HttpClient). The metadata
/// client converts it the same way.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ClientInitError {
    /// This CPU can't run the TLS provider (`fuz_sys::tls`).
    #[error(transparent)]
    UnsupportedCpu(#[from] fuz_sys::tls::UnsupportedCpu),
    /// The client builder failed — this machine's TLS setup (its certificate
    /// trust store, say) is unusable.
    #[error("{reason}")]
    Build {
        /// The client builder's failure detail.
        reason: String,
    },
}

/// The process's registry client, built at the first call; every later call
/// returns a handle to the same client, or the same build failure.
///
/// # Errors
///
/// [`ClientInitError`] when the client can't be built — deterministic, so the
/// outcome is kept and every caller in the run gets it.
pub fn shared_client() -> Result<reqwest::Client, ClientInitError> {
    static CLIENT: OnceLock<Result<reqwest::Client, ClientInitError>> = OnceLock::new();
    CLIENT.get_or_init(build_client).clone()
}

/// Build a client under the module's policy.
fn build_client() -> Result<reqwest::Client, ClientInitError> {
    // IMPORTANT — do NOT enable reqwest's transfer-decompression (`gzip` /
    // `brotli` / `deflate` features), for *both* correctness and performance:
    //   - Correctness: fuzi hashes the **raw transferred bytes** against the
    //     lockfile sha512, which is computed over the *gzipped* `.tar.gz`. If
    //     reqwest auto-decompressed a `Content-Encoding`-marked body, every
    //     integrity check would mismatch.
    //   - Performance: there is nothing to gain — the payload is *already* gzip,
    //     and HTTP-recompressing high-entropy data saves ~0 bytes while costing
    //     CPU on both ends. npm registries serve `.tgz` as identity-encoded
    //     `application/octet-stream`, and without the feature reqwest advertises
    //     no `Accept-Encoding`, so we receive exactly the raw bytes we hash.
    // The metadata client sets `Accept-Encoding: gzip` per request and decodes
    // the body itself, under a decompressed-size cap. The workspace `reqwest`
    // features are `["json", "rustls-no-provider", "stream"]` (no
    // decompression) by design — this comment guards that against a future
    // feature bump. TLS verification is on (rustls + the graviola provider that
    // `fuz_sys::tls` installs as the process default).
    fuz_sys::tls::ensure_crypto_provider()?;
    reqwest::Client::builder()
        .user_agent(concat!("fuzi/", env!("CARGO_PKG_VERSION")))
        .redirect(redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
        .map_err(|e| ClientInitError::Build {
            reason: e.to_string(),
        })
}

/// How fuzi reads a registry response's status. Each caller words its own
/// message; the classes are shared so a tarball and a packument never
/// disagree about what a status means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusClass {
    /// 2xx.
    Success,
    /// `304 Not Modified` — the answer to a conditional request, and to
    /// nothing else: a caller that sent no `If-None-Match` reads it as
    /// [`StatusClass::Redirect`], the 3xx class it belongs to.
    NotModified,
    /// Any other 3xx: never followed, permanent (the same request gets the
    /// same answer).
    Redirect,
    /// `404 Not Found` — permanent; the metadata client's "not in the
    /// registry".
    NotFound,
    /// `408` / `429` ([`is_transient_client_status`]) — "not now", transient.
    Busy,
    /// Every other 4xx — the registry's definitive refusal, permanent.
    Refused,
    /// 5xx and anything else non-2xx — the registry may recover, transient.
    Unavailable,
}

/// Classify `status`.
pub fn status_class(status: StatusCode) -> StatusClass {
    if status.is_success() {
        StatusClass::Success
    } else if status == StatusCode::NOT_MODIFIED {
        StatusClass::NotModified
    } else if status.is_redirection() {
        StatusClass::Redirect
    } else if status == StatusCode::NOT_FOUND {
        StatusClass::NotFound
    } else if is_transient_client_status(status) {
        StatusClass::Busy
    } else if status.is_client_error() {
        StatusClass::Refused
    } else {
        StatusClass::Unavailable
    }
}

/// Sort a failed `send()` — no response arrived — into the TLS-certificate
/// class or the transient one.
///
/// A rejected server certificate is deterministic: the same chain checked
/// against the same trust fails the same way on every run, so exiting 75
/// "re-run to retry" would loop an agent. It is the machine's (or its proxy's)
/// trust that must change, so it becomes [`FetchError::TlsCertificate`] and
/// exits `EX_CONFIG` (78). Everything else here — refused connection, timeout,
/// reset, DNS — stays transient.
///
/// The residual: a DNS `NXDOMAIN` also stays transient. Through reqwest it is
/// indistinguishable from an offline resolver (both arrive as a connect error
/// with the resolver's message), and misreading "offline" as permanent would be
/// the worse error.
pub fn classify_send_error<E>(url: &str, error: &reqwest::Error) -> FetchError<E> {
    tls_certificate_rejection(error).map_or_else(
        || FetchError::Transport(format!("request to {url} failed: {error}")),
        |rejection| FetchError::TlsCertificate {
            host: url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_else(|| url.to_owned()),
            reason: rejection.to_string(),
        },
    )
}

/// The rustls certificate verdict anywhere in `error`'s source chain.
///
/// Matched: [`rustls::Error::InvalidCertificate`] (expired, unknown issuer,
/// wrong name, revoked, bad signature …), [`rustls::Error::NoCertificatesPresented`],
/// and [`rustls::Error::InvalidCertRevocationList`] — each is fuzi's own
/// verdict on what the server presented, measured against local trust, and so
/// repeats on a re-run. Not matched: an alert the *peer* sent
/// (`AlertReceived`, possibly about its own state) and the negotiation
/// failures (`PeerIncompatible` / `PeerMisbehaved`), which are not a question
/// of trust and can be a middlebox's transient fault.
/// (`InvalidCertRevocationList` is unreachable today — fuzi configures no CRLs —
/// and is listed so a future CRL setup stays in the class.)
///
/// An [`std::io::Error`] link is followed through `get_ref()`, not
/// `source()`: `source()` skips the error it wraps (returning *that* error's
/// source), and the handshake failure reaches hyper as rustls's verdict inside
/// an `io::Error` inside another `io::Error` — a `source()` walk never sees it.
fn tls_certificate_rejection<'e>(
    error: &'e (dyn std::error::Error + 'static),
) -> Option<&'e rustls::Error> {
    let is_certificate = |e: &rustls::Error| {
        matches!(
            e,
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::NoCertificatesPresented
                | rustls::Error::InvalidCertRevocationList(_)
        )
    };
    let mut link = Some(error);
    while let Some(e) = link {
        if let Some(tls) = e.downcast_ref::<rustls::Error>() {
            return is_certificate(tls).then_some(tls);
        }
        link = e.downcast_ref::<std::io::Error>().map_or_else(
            || e.source(),
            |io| {
                io.get_ref()
                    .map(|inner| -> &(dyn std::error::Error + 'static) { inner })
            },
        );
    }
    None
}

/// The 4xx statuses that are a registry's "not now" rather than its "never":
/// `408 Request Timeout` and `429 Too Many Requests` (a rate limit — the common
/// one on a cold install's burst of tarball fetches).
///
/// They take the transient class so the exit-code taxonomy's "re-run to retry"
/// stays true in both directions: a yanked tarball never loops an agent, and a
/// rate-limited one is not reported as a lockfile the user must change.
///
/// `425 Too Early` is deliberately **not** here. It refuses a request sent as
/// TLS 1.3 early data (0-RTT), and fuzi never sends any — reqwest leaves
/// `tls_early_data` off and this client does not turn it on — so a 425 is not
/// the replay refusal a re-run would clear: it is a registry or intermediary
/// answering a request it should not, and it takes the permanent class with
/// every other 4xx.
fn is_transient_client_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_client_builds() {
        assert!(shared_client().is_ok());
    }

    #[test]
    fn status_classes() {
        let class = |code: u16| status_class(StatusCode::from_u16(code).unwrap());
        assert_eq!(class(200), StatusClass::Success);
        assert_eq!(class(203), StatusClass::Success);
        assert_eq!(class(304), StatusClass::NotModified);
        assert_eq!(class(301), StatusClass::Redirect);
        assert_eq!(class(302), StatusClass::Redirect);
        assert_eq!(class(307), StatusClass::Redirect);
        assert_eq!(class(404), StatusClass::NotFound);
        assert_eq!(class(408), StatusClass::Busy);
        assert_eq!(class(429), StatusClass::Busy);
        assert_eq!(class(401), StatusClass::Refused);
        assert_eq!(class(403), StatusClass::Refused);
        assert_eq!(class(410), StatusClass::Refused);
        assert_eq!(class(425), StatusClass::Refused);
        assert_eq!(class(500), StatusClass::Unavailable);
        assert_eq!(class(503), StatusClass::Unavailable);
    }

    #[test]
    fn certificate_verdicts_are_found_through_a_wrapping_io_error() {
        // `io::Error::source` skips the error it wraps, which is how rustls's
        // verdict travels — the walk must open each `io::Error` itself.
        // The shape reqwest produces: rustls inside `io::Error` inside `io::Error`.
        let wrapped = std::io::Error::other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
        ));
        let outer = Outer(wrapped);
        assert!(matches!(
            tls_certificate_rejection(&outer),
            Some(rustls::Error::InvalidCertificate(_))
        ));
        // A non-certificate TLS failure stays out of the class (transient).
        let other = Outer(std::io::Error::other(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        )));
        assert!(tls_certificate_rejection(&other).is_none());
        let plain = Outer(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert!(tls_certificate_rejection(&plain).is_none());
    }

    /// One link of wrapping above an `io::Error`, as hyper's connect error is.
    #[derive(Debug)]
    struct Outer(std::io::Error);

    impl std::fmt::Display for Outer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("connect error")
        }
    }

    impl std::error::Error for Outer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }
}
