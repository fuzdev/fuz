//! `ConnectionCloser` capability — close live connections (WebSocket and SSE)
//! on revocation (session revoke, password change, logout, …).
//!
//! Decouples the revocation handlers and the audit listener chain from a
//! concrete connection registry. `fuz_realtime` implements it on each of its
//! registries — `ConnectionRegistry` (WS) and `SseRegistry` (SSE) — and
//! `RealtimeCloser` fans one call out to both, which is the impl a consumer
//! with both transports binds; consumers without a live-connection surface
//! bind [`NoopConnectionCloser`].
//!
//! It extends [`fuz_http::ShutdownCloser`], so the closer a server already
//! holds is also one of its router's serve duties (`fuz_http::ServeDuties`),
//! which `fuz_http::serve_with_shutdown` closes every live connection through
//! when the server shuts down: one capability reaches every transport for
//! revocation and shutdown alike.
//!
//! ## Why the handlers close directly
//!
//! The one revocation no handler closes for is a role's
//! ([`ConnectionCloseTarget::Role`]): its close comes from its audit row. Both
//! role-revoke handlers write that row inside the request transaction, and
//! [`crate::AuditEmitter::emit_in_tx`] queues the row's close on the closer
//! [`crate::register_revocation_guard`] bound, beside the listener's — so a
//! revoke that commits closes, and one whose commit step fails closes too.
//!
//! The audit listener closes connections too, once the audit row has
//! committed. Every revocation writes its row in its own transaction (the
//! REST `/logout` and `/password` handlers included), so a revocation that
//! commits has its row. The handler's own close still runs first, straight
//! after the commit, rather than waiting on the listener fan-out — so the
//! closer it holds must reach **every** transport whose connections outlive
//! their credential, SSE included: a stream is authorized once at open and
//! never rechecks.
//!
//! Cold path — `Arc<dyn ConnectionCloser>` is correct.
//!
//! ## Closing after commit
//!
//! A revocation that runs inside a request transaction (the RPC
//! `*_revoke*` / `account_delete` / `account_purge` handlers, and
//! `account_token_create` for the tokens its cap evicts) must not close
//! connections until that transaction commits: a client told "revoked" rechecks
//! its session straight away, and before the commit the row it probes is
//! still there, so the probe reads "valid" and the client is left holding a
//! dead socket. [`queue_connection_close`] defers the close onto the request's
//! post-commit queue — run after the commit, dropped on a rollback, so a
//! rolled-back revocation also leaves the connections alone. REST handlers close
//! inline once their own write has committed — `/logout`'s session delete,
//! `/login`'s session-cap eviction, and `/password`'s change each after the
//! transaction it opens, so one that rolls back closes nothing.
//!
//! ## Closing on a failed commit
//!
//! A commit step that fails — the `COMMIT` refused, or its answer lost — may
//! have landed the revocation, and a connection left open on a revoked
//! credential never rechecks it. So queued closes run then too
//! ([`crate::AuditPostCommit::queue_close`]), and `/logout`, `/password`, and
//! `/login` (the sessions its cap evicted) close before answering their 500
//! (`close_after_failed_commit`). Only the
//! closes: broadcasts and listener fan-out stay discarded, since announcing
//! rows that may not exist is not safe to over-fire, while an extra close only
//! drops a socket that reconnects on a credential still good. A handler
//! error, a statement error, a refused audit row, or a commit never sent (the
//! failed probe of [`fuz_db::commit_checked`]) closes nothing.
//! The scheduled session sweep ([`crate::auth_cleanup`]) is the one close
//! with no request behind it: it closes each expired session it deletes, after
//! the commit of the transaction that deletes them.
//!
//! Connection admission leans on the same rule. A connection that is still
//! opening registers first and then re-reads its credential, acting actor,
//! and roles ([`crate::recheck_admission`], shared by the WS upgrade and the
//! SSE stream): a close that missed the registration must belong to a
//! revocation that re-read can see, which holds only if the close came after
//! the commit. A close fired before its commit
//! could miss the registration *and* be invisible to the re-read, and the
//! connection would open on the revoked credential.

use std::sync::Arc;

use fuz_http::{ShutdownCloser, ShutdownFuture};

use crate::audit_emitter::AuditPostCommit;

/// Close live connections (WebSocket and SSE) by identity.
///
/// One method, [`Self::close_connections`], taking the [`ConnectionCloseTarget`] a
/// revocation names — a handler's direct close, [`queue_connection_close`]'s
/// deferred one, and the audit listener's
/// ([`ConnectionCloseTarget::from_audit_event`]) all reach an impl through it.
/// It returns how many connections it closed. Closing is idempotent: a
/// connection already gone simply isn't counted, so the handler's direct
/// close and the audit listener's close on the same revocation compose.
///
/// Sync — implementations must not `.await` inside (audit listener tasks run
/// it synchronously on the emit fan-out; an internal `.await` could deadlock
/// the runtime).
///
/// The [`ShutdownCloser`] supertrait is the shutdown half: every impl also
/// closes all of its connections, and waits for them to finish closing, when
/// the server stops — so an `Arc<dyn ConnectionCloser>` becomes the router's
/// `fuz_http::ServeDuties` closer as it is (it upcasts to
/// `Arc<dyn ShutdownCloser>`). Its `wait_closed` is the one async method, and
/// only shutdown calls it.
///
/// **Object-safe** — consumed as `Arc<dyn ConnectionCloser>`.
pub trait ConnectionCloser: ShutdownCloser {
    /// Close every connection `target` names — pending admission or admitted
    /// — returning how many closed.
    fn close_connections(&self, target: &ConnectionCloseTarget) -> usize;
}

/// No-op implementation. Useful for consumers without a live-connection
/// surface (headless CLIs, smoke-test binaries): it closes nothing, on
/// revocation or on shutdown.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopConnectionCloser;

impl ShutdownCloser for NoopConnectionCloser {
    fn close_all_connections(&self) -> usize {
        0
    }
    fn wait_closed(&self) -> ShutdownFuture<'_> {
        Box::pin(std::future::ready(()))
    }
}

impl ConnectionCloser for NoopConnectionCloser {
    fn close_connections(&self, _: &ConnectionCloseTarget) -> usize {
        0
    }
}

/// Which connections a revocation closes — the argument of
/// [`ConnectionCloser::close_connections`] and [`queue_connection_close`].
///
/// Twin of `fuz_app`'s `ConnectionCloseTarget`, one variant per revocation
/// close (shutdown's close-all is [`ShutdownCloser`], never a revocation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionCloseTarget {
    /// Connections authenticated by this session-token hash.
    Session(String),
    /// Connections authenticated by this API token id.
    Token(String),
    /// Every connection of this account.
    Account(uuid::Uuid),
    /// This account's connections whose endpoint gated them on this role —
    /// the close for a revoked **global** grant of it (a role gate admits on
    /// global grants only, so revoking a scoped one closes nothing;
    /// [`Self::from_audit_event`] filters). A WebSocket closes with
    /// `WS_CLOSE_PERMISSION_REVOKED`, not a revocation's code: the credential
    /// is still good.
    ///
    /// **Over-closes an any-of gate**: a connection whose endpoint listed
    /// several roles closes on the loss of any of them, whether or not the
    /// account still holds another; its client reconnects into the gate when
    /// it still qualifies. No handler queues it: the role-revoke audit row's
    /// close is its only one, queued by the emitter and run by the listener
    /// (module doc).
    Role {
        /// The account that lost the role.
        account_id: uuid::Uuid,
        /// The role it lost.
        role: String,
    },
}

/// Queue a connection close on `post_commit`, run after the request commits.
///
/// It also runs when the commit step fails, and never on a rollback. See the
/// module doc for why an in-transaction revocation must not close inline, and
/// why a failed commit still closes.
pub fn queue_connection_close(
    post_commit: &dyn AuditPostCommit,
    closer: &Arc<dyn ConnectionCloser>,
    target: ConnectionCloseTarget,
) {
    post_commit.queue_close(closer, target);
}

/// Close `targets` when `error` is the commit step's own failure
/// ([`fuz_db::DbError::CommitFailed`]), which may have landed the revocation —
/// for a REST handler that owns its transaction, before it answers the 500.
/// Any other error closes nothing: the commit was never sent.
pub(crate) fn close_after_failed_commit(
    error: &fuz_db::DbError,
    closer: &dyn ConnectionCloser,
    targets: &[ConnectionCloseTarget],
    route: &'static str,
) {
    if targets.is_empty() || !matches!(error, fuz_db::DbError::CommitFailed(_)) {
        return;
    }
    tracing::warn!(
        route,
        "commit failed: closing the revocation's connections anyway"
    );
    for target in targets {
        closer.close_connections(target);
    }
}

#[cfg(test)]
mod tests {
    use parking_lot::Mutex;

    use super::*;
    use crate::audit_emitter::CollectingAuditPostCommit;

    /// Records each close instead of closing anything.
    #[derive(Default)]
    struct RecordingCloser {
        closed: Mutex<Vec<ConnectionCloseTarget>>,
    }

    impl ShutdownCloser for RecordingCloser {
        fn close_all_connections(&self) -> usize {
            0
        }
        fn wait_closed(&self) -> ShutdownFuture<'_> {
            Box::pin(std::future::ready(()))
        }
    }

    impl ConnectionCloser for RecordingCloser {
        fn close_connections(&self, target: &ConnectionCloseTarget) -> usize {
            self.closed.lock().push(target.clone());
            1
        }
    }

    impl RecordingCloser {
        fn closed(&self) -> Vec<ConnectionCloseTarget> {
            self.closed.lock().clone()
        }
    }

    #[tokio::test]
    async fn queued_closes_wait_for_the_commit() {
        let recording = Arc::new(RecordingCloser::default());
        let closer: Arc<dyn ConnectionCloser> = Arc::<RecordingCloser>::clone(&recording);
        let post_commit = CollectingAuditPostCommit::default();
        let account = uuid::Uuid::new_v4();
        let targets = vec![
            ConnectionCloseTarget::Session("hash".to_owned()),
            ConnectionCloseTarget::Token("tok_1".to_owned()),
            ConnectionCloseTarget::Account(account),
            ConnectionCloseTarget::Role {
                account_id: account,
                role: "admin".to_owned(),
            },
        ];
        for target in &targets {
            queue_connection_close(&post_commit, &closer, target.clone());
        }
        assert!(
            recording.closed().is_empty(),
            "nothing closes before the commit"
        );
        post_commit.drain().await;
        assert_eq!(
            recording.closed(),
            targets,
            "each target closes once, after the commit"
        );
    }

    #[test]
    fn a_failure_other_than_the_commit_step_closes_nothing() {
        // only `DbError::CommitFailed` may have landed the revocation; any
        // other error means the `COMMIT` was never sent. A driver error can't
        // be built outside the driver, so variants without one stand in here
        // for the probe arm, which `fuz_actions`' dispatch suite drives for
        // real (`swallowed_statement_error_closes_nothing`).
        let recording = RecordingCloser::default();
        let target = ConnectionCloseTarget::Account(uuid::Uuid::new_v4());
        for error in [
            fuz_db::DbError::InvalidIdentifier("x".to_owned()),
            fuz_db::DbError::PoolBuild("x".to_owned()),
            fuz_db::DbError::InvalidUrl("x".to_owned()),
        ] {
            close_after_failed_commit(&error, &recording, std::slice::from_ref(&target), "/test");
        }
        assert!(recording.closed().is_empty());
    }

    #[tokio::test]
    async fn a_queued_close_is_queued_once_per_closer_and_target() {
        // a handler's close and its audit row's name the same one
        let recording = Arc::new(RecordingCloser::default());
        let closer: Arc<dyn ConnectionCloser> = Arc::<RecordingCloser>::clone(&recording);
        let other: Arc<dyn ConnectionCloser> = Arc::new(RecordingCloser::default());
        let post_commit = CollectingAuditPostCommit::default();
        let account = ConnectionCloseTarget::Account(uuid::Uuid::new_v4());
        queue_connection_close(&post_commit, &closer, account.clone());
        queue_connection_close(&post_commit, &closer, account.clone());
        queue_connection_close(&post_commit, &other, account.clone());
        let session = ConnectionCloseTarget::Session("hash".to_owned());
        queue_connection_close(&post_commit, &closer, session.clone());
        post_commit.drain().await;
        assert_eq!(recording.closed(), [account, session]);
    }

    #[tokio::test]
    async fn a_dropped_queue_closes_nothing() {
        // a rollback drops the queue unrun — the revocation never happened
        let recording = Arc::new(RecordingCloser::default());
        let closer: Arc<dyn ConnectionCloser> = Arc::<RecordingCloser>::clone(&recording);
        let post_commit = CollectingAuditPostCommit::default();
        queue_connection_close(
            &post_commit,
            &closer,
            ConnectionCloseTarget::Account(uuid::Uuid::new_v4()),
        );
        drop(post_commit);
        assert!(recording.closed().is_empty());
    }
}
