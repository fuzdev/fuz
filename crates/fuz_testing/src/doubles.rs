//! In-process test doubles for the spine's capabilities: a pool that never
//! connects ([`unreachable_pool`]), a connection closer that records what it
//! is asked to close ([`RecordingConnectionCloser`]), a client that never
//! answers a request ([`InertActionPeer`]), and a bootstrap token held in
//! memory ([`MemoryBootstrapTokenStore`]).

#![expect(
    clippy::expect_used,
    reason = "a test harness: a setup fault panics loudly naming the step, and the in-tests carve-out doesn't reach a library module"
)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use fuz_auth::{BootstrapTokenStore, ConnectionCloseTarget, ConnectionCloser};
use fuz_db::Pool;
use fuz_http::{ShutdownCloser, ShutdownFuture};
use fuz_realtime::{ActionPeer, ConnectionId, PeerError};
use fuz_sys::secure_file::BurnOutcome;
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::Notify;

/// A database URL nothing answers: port `1` on loopback refuses a connection
/// at once, with no DNS lookup and no wait on a timeout.
///
/// For a pool or a `DATABASE_URL` that must parse but is never meant to be
/// reached. The in-source unit tests of the crates `fuz_testing` depends on
/// can't name it (a dev-dependency there is another instance of their crate)
/// and spell the same shape.
pub const UNREACHABLE_DATABASE_URL: &str = "postgres://unreachable@127.0.0.1:1/unreachable";

/// A pool over [`UNREACHABLE_DATABASE_URL`]: building it connects to nothing
/// (`deadpool` connects on the first checkout), and every checkout fails.
///
/// For a test whose code under test refuses before the database, or one that
/// pins what a handler answers when its checkout fails.
///
/// # Panics
///
/// Never reached — the URL parses.
#[must_use]
pub fn unreachable_pool() -> Pool {
    fuz_db::create_pool(UNREACHABLE_DATABASE_URL, &fuz_db::PoolOptions::default())
        .expect("an unreachable pool builds without connecting")
}

/// A [`ConnectionCloser`] that closes nothing and records every target it is
/// asked to close, in order.
///
/// A test asserts *that* a handler or listener asked for the right close,
/// apart from whether a registry held a matching connection.
///
/// It reports [`Self::with_closes`]'s count as closed for each target (`0` by
/// default, a server with no live connection), and closes nothing on
/// shutdown.
///
/// `fuz_auth`'s own unit tests keep a copy of their own: there a
/// dev-dependency on this crate is another instance of `fuz_auth`, whose
/// trait the copy couldn't implement.
#[derive(Debug, Default)]
pub struct RecordingConnectionCloser {
    closed: Mutex<Vec<ConnectionCloseTarget>>,
    closes: usize,
}

impl RecordingConnectionCloser {
    /// A closer that reports `closes` connections closed for each target —
    /// for code that acts on the count.
    #[must_use]
    pub fn with_closes(closes: usize) -> Self {
        Self {
            closed: Mutex::default(),
            closes,
        }
    }

    /// Every target asked for so far, in order.
    #[must_use]
    pub fn closed(&self) -> Vec<ConnectionCloseTarget> {
        self.closed.lock().clone()
    }
}

impl ShutdownCloser for RecordingConnectionCloser {
    fn close_all_connections(&self) -> usize {
        0
    }

    fn wait_closed(&self) -> ShutdownFuture<'_> {
        Box::pin(std::future::ready(()))
    }
}

impl ConnectionCloser for RecordingConnectionCloser {
    fn close_connections(&self, target: &ConnectionCloseTarget) -> usize {
        self.closed.lock().push(target.clone());
        self.closes
    }
}

/// An [`ActionPeer`] whose client never replies: each request waits out its
/// timeout and fails [`PeerError::Timeout`], counting that it was asked.
///
/// For a test of what a handler holds while it awaits its caller — a silent
/// client parks it for the whole timeout.
#[derive(Debug, Default)]
pub struct InertActionPeer {
    asked: AtomicUsize,
    on_ask: Notify,
}

impl InertActionPeer {
    /// A peer asked nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many requests have reached the peer.
    #[must_use]
    pub fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// Wait until `count` requests in all have reached the peer; bound it
    /// with a timeout.
    pub async fn until_asked(&self, count: usize) {
        loop {
            let notified = self.on_ask.notified();
            if self.asked() >= count {
                return;
            }
            notified.await;
        }
    }
}

impl ActionPeer for InertActionPeer {
    fn request<'a>(
        &'a self,
        _conn: ConnectionId,
        _method: &'a str,
        _params: &'a Value,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Value, PeerError>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.on_ask.notify_waiters();
            tokio::time::sleep(timeout).await;
            Err(PeerError::Timeout)
        })
    }
}

/// A [`BootstrapTokenStore`] in memory that models the burn.
///
/// `read_token` returns the held bytes until `burn_token` takes them, then
/// fails as a missing file does. A store built with [`Self::undeletable`]
/// refuses the burn and keeps the token, as a directory the server can't
/// write does; one built with [`Self::missing`] fails every read, as a
/// missing or unreadable token file does.
///
/// [`Self::with_token`] and [`Self::undeletable`] return the store and the
/// flag its burn sets; [`Self::missing`] returns the store alone.
#[derive(Debug)]
pub struct MemoryBootstrapTokenStore {
    token: Mutex<Option<Vec<u8>>>,
    burn_fails: bool,
    burned: Arc<AtomicBool>,
}

impl MemoryBootstrapTokenStore {
    fn build(
        token: Option<&[u8]>,
        burn_fails: bool,
    ) -> (Arc<dyn BootstrapTokenStore>, Arc<AtomicBool>) {
        let burned = Arc::new(AtomicBool::new(false));
        let store = Arc::new(Self {
            token: Mutex::new(token.map(<[u8]>::to_vec)),
            burn_fails,
            burned: Arc::clone(&burned),
        });
        (store, burned)
    }

    /// A store holding `token`, plus the flag its burn sets.
    #[must_use]
    pub fn with_token(token: &[u8]) -> (Arc<dyn BootstrapTokenStore>, Arc<AtomicBool>) {
        Self::build(Some(token), false)
    }

    /// A store holding `token` whose burn fails and keeps it, plus the flag
    /// (never set).
    #[must_use]
    pub fn undeletable(token: &[u8]) -> (Arc<dyn BootstrapTokenStore>, Arc<AtomicBool>) {
        Self::build(Some(token), true)
    }

    /// A store whose every read fails `NotFound`.
    #[must_use]
    pub fn missing() -> Arc<dyn BootstrapTokenStore> {
        Self::build(None, false).0
    }
}

impl BootstrapTokenStore for MemoryBootstrapTokenStore {
    fn read_token(&self) -> BoxFuture<'_, io::Result<Vec<u8>>> {
        let token = self.token.lock().clone();
        Box::pin(async move {
            token.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "token file missing"))
        })
    }

    fn burn_token(&self) -> BoxFuture<'_, io::Result<BurnOutcome>> {
        let result = if self.burn_fails {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "token directory not writable",
            ))
        } else {
            self.burned.store(true, Ordering::SeqCst);
            Ok(if self.token.lock().take().is_some() {
                BurnOutcome::Burned
            } else {
                BurnOutcome::AlreadyGone
            })
        };
        Box::pin(async move { result })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_each_target_in_order_and_reports_its_count() {
        let closer = RecordingConnectionCloser::with_closes(2);
        let session = ConnectionCloseTarget::Session("hash".to_owned());
        let token = ConnectionCloseTarget::Token("tok_x".to_owned());
        assert_eq!(closer.close_connections(&session), 2);
        assert_eq!(closer.close_connections(&token), 2);
        assert_eq!(closer.closed(), [session, token]);
        assert_eq!(closer.close_all_connections(), 0);
        let default = RecordingConnectionCloser::default();
        assert_eq!(
            default.close_connections(&ConnectionCloseTarget::Token("t".to_owned())),
            0
        );
    }

    #[tokio::test]
    async fn an_inert_peer_counts_each_request_and_times_it_out() {
        let peer = InertActionPeer::new();
        let conn = fuz_realtime::ConnectionRegistry::new()
            .add_connection(
                fuz_realtime::connection_channel(1 << 10).0,
                fuz_realtime::ConnectionIdentity::default(),
                fuz_realtime::SignalToken::new(),
            )
            .id;
        let (reply, ()) = tokio::join!(
            peer.request(conn, "ask", &Value::Null, Duration::from_millis(10)),
            peer.until_asked(1),
        );
        assert!(matches!(reply, Err(PeerError::Timeout)));
        assert_eq!(peer.asked(), 1);
    }

    #[tokio::test]
    async fn an_unreachable_pool_builds_and_refuses_a_checkout() {
        assert!(unreachable_pool().get().await.is_err());
    }
}
