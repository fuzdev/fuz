//! Doubles more than one suite hands a handler: password hashers that never
//! finish or are refused, and a closer that reads what had committed.

use std::sync::Arc;

use futures::FutureExt;
use futures::future::BoxFuture;
use fuz_auth::{
    ConnectionCloseTarget, ConnectionCloser, HashedPassword, PasswordHashError, PasswordHasher,
    PasswordWorkBusy,
};
use fuz_db::Pool;
use fuz_testing::query_scalar;
use tokio::sync::Notify;

/// A [`PasswordHasher`] whose `verify` and `hash` never finish, signalling
/// once either is first polled — the Argon2 work a request is dropped in the
/// middle of.
pub struct ParkedHasher {
    started: Arc<Notify>,
}

impl ParkedHasher {
    /// The hasher and the signal that its work started.
    pub fn new() -> (Arc<Self>, Arc<Notify>) {
        let started = Arc::new(Notify::new());
        let hasher = Arc::new(Self {
            started: Arc::clone(&started),
        });
        (hasher, started)
    }

    fn park<T: Send + 'static>(&self) -> BoxFuture<'static, T> {
        let started = Arc::clone(&self.started);
        async move {
            started.notify_one();
            std::future::pending().await
        }
        .boxed()
    }
}

impl PasswordHasher for ParkedHasher {
    fn hash(
        &self,
        _password: String,
    ) -> BoxFuture<'static, Result<HashedPassword, PasswordHashError>> {
        self.park()
    }

    fn verify(
        &self,
        _password: String,
        _hash: String,
    ) -> BoxFuture<'static, Result<bool, PasswordWorkBusy>> {
        self.park()
    }

    fn dummy_hash(&self) -> &'static str {
        "parked-dummy-hash"
    }
}

/// A [`PasswordHasher`] whose every verify and hash is refused at admission,
/// as the production gate refuses past its waiters or its wait bound.
pub struct BusyHasher;

impl PasswordHasher for BusyHasher {
    fn hash(
        &self,
        _password: String,
    ) -> BoxFuture<'static, Result<HashedPassword, PasswordHashError>> {
        async { Err(PasswordHashError::Busy(PasswordWorkBusy)) }.boxed()
    }

    fn verify(
        &self,
        _password: String,
        _hash: String,
    ) -> BoxFuture<'static, Result<bool, PasswordWorkBusy>> {
        async { Err(PasswordWorkBusy) }.boxed()
    }

    fn dummy_hash(&self) -> &'static str {
        "busy-dummy-hash"
    }
}

/// A [`ConnectionCloser`] that, at each session close, counts the
/// `auth_session` rows left for that id on a pooled connection of its own, so
/// it sees only committed state: `0` once the delete has committed, `1` for a
/// close made ahead of it.
///
/// It refuses any other target, and needs a multi-thread runtime.
pub struct CommitProbingCloser {
    pool: Pool,
    seen_at_close: parking_lot::Mutex<Vec<(String, i64)>>,
}

impl CommitProbingCloser {
    pub fn new(pool: &Pool) -> Arc<Self> {
        Arc::new(Self {
            pool: pool.clone(),
            seen_at_close: parking_lot::Mutex::default(),
        })
    }

    /// `(session id, rows seen at its close)`, in close order.
    pub fn seen_at_close(&self) -> Vec<(String, i64)> {
        self.seen_at_close.lock().clone()
    }
}

impl fuz_http::ShutdownCloser for CommitProbingCloser {
    fn close_all_connections(&self) -> usize {
        0
    }
    fn wait_closed(&self) -> fuz_http::ShutdownFuture<'_> {
        Box::pin(std::future::ready(()))
    }
}

impl ConnectionCloser for CommitProbingCloser {
    fn close_connections(&self, target: &ConnectionCloseTarget) -> usize {
        let ConnectionCloseTarget::Session(session_id) = target else {
            unreachable!("only sessions are closed here: {target:?}")
        };
        // `ConnectionCloser` is sync; `block_in_place` lets it read the DB from a
        // multi-thread runtime.
        let seen: i64 = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(query_scalar(
                &self.pool,
                "SELECT count(*) FROM auth_session WHERE id = $1",
                &[session_id],
            ))
        });
        self.seen_at_close.lock().push((session_id.clone(), seen));
        0
    }
}
