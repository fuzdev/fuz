//! A composed router served on loopback, for a test that needs a real socket.

#![expect(
    clippy::expect_used,
    reason = "a test harness: a setup fault panics loudly, and the in-tests carve-out doesn't reach a library module"
)]

use std::net::{Ipv4Addr, SocketAddr};

use fuz_http::{CancellationToken, GatedRouter, ServeShutdown};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// A router [`serve_router`] is serving.
#[derive(Debug)]
pub struct ServedRouter {
    /// The loopback address it listens on.
    pub addr: SocketAddr,
    /// Cancel it to shut the server down as production does.
    pub shutdown: CancellationToken,
    /// Resolves once the shutdown is done, with what it gave up on.
    pub task: JoinHandle<Result<ServeShutdown, std::io::Error>>,
}

/// Serve `router` on a loopback port of its own, as production serves it:
/// `fuz_http::serve_with_shutdown`, with the router's own duties and the
/// default drain timeout.
///
/// It serves until [`ServedRouter::shutdown`] is cancelled or the test's
/// runtime ends; dropping the [`ServedRouter`] stops nothing.
///
/// # Panics
///
/// When no loopback port can be bound.
pub async fn serve_router(router: GatedRouter) -> ServedRouter {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind a loopback port");
    let addr = listener.local_addr().expect("the bound address");
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(fuz_http::serve_with_shutdown(
        listener,
        router,
        shutdown.clone(),
        Vec::new(),
        fuz_http::DEFAULT_DRAIN_TIMEOUT,
    ));
    ServedRouter {
        addr,
        shutdown,
        task,
    }
}
