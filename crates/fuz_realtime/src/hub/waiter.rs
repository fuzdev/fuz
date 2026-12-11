//! The disconnect waiter: one task per connection, armed on the first thing
//! the connection reserves and kept for its life, that waits on the
//! connection's socket token — the token every close path cancels, read
//! crate-privately from [`ConnectionRegistry`] — and then has the registry
//! release everything the connection holds.
//!
//! The task holds the registry weakly, so it never keeps a dropped registry
//! alive, and the release runs as its own task, so a close made inside a
//! fan-out (an overflow) never re-enters the registry under its lock.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

use tokio_util::sync::CancellationToken;

use crate::connection::ConnectionId;
use crate::connection_registry::ConnectionRegistry;

/// A registry a waiter releases a closed connection from.
pub trait ReleaseConnection: Send + Sync + 'static {
    /// Release everything `connection_id` holds; its socket closed.
    fn release_connection(&self, connection_id: ConnectionId);
}

/// A registry's disconnect waiters, counted while they live.
#[derive(Debug, Default)]
pub struct Waiters {
    live: Arc<AtomicUsize>,
}

impl Waiters {
    /// Arm the connection's one waiter over `registry`, answering its socket
    /// token, or `None` (arming nothing) when the connection is gone or
    /// closing. A registry calls it once per connection, on the connection's
    /// first reserve. Spawns a task, so it runs inside a tokio runtime.
    pub fn arm<R: ReleaseConnection>(
        &self,
        registry: &Arc<R>,
        connections: &ConnectionRegistry,
        connection_id: ConnectionId,
    ) -> Option<CancellationToken> {
        let signal = connections
            .socket_signal(connection_id)
            .filter(|signal| !signal.is_cancelled())?;
        let registry: Weak<R> = Arc::downgrade(registry);
        let live = LiveWaiter::new(&self.live);
        let waited = signal.clone();
        tokio::spawn(async move {
            let _live = live;
            waited.cancelled().await;
            if let Some(registry) = registry.upgrade() {
                registry.release_connection(connection_id);
            }
        });
        Some(signal)
    }

    /// Waiters alive.
    #[cfg(test)]
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
}

/// Counts one waiter while it lives.
struct LiveWaiter(Arc<AtomicUsize>);

impl LiveWaiter {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for LiveWaiter {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
