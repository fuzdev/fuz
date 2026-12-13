//! Post-commit effects queue.
//!
//! Handlers queue **non-DB side-channels** here — audit listener fan-out,
//! WS broadcasts, log lines, anything that should fire after the request
//! transaction commits but should NOT fire if it rolls back.
//!
//! ## Revocations: run even on a failed commit
//!
//! Effects run iff the transaction committed; revocations also run when the
//! commit step fails. A `COMMIT` refused or left unanswered may have landed
//! the revocation, and whatever holds the revoked authority in memory never
//! rechecks it — a connection open on a revoked credential, a room seat or
//! watch admitted under a removed membership — while running one that didn't
//! land ends what held authority still good: a closed socket reconnects, and
//! an evicted seat or watch is the client's to rejoin, read afresh, or to end
//! (a rare, recoverable over-eviction, where a missed one would leak). So
//! revocations are entries of their own in the one ordered queue:
//! closes queued through [`fuz_auth::queue_connection_close`] (or an in-tx
//! revocation audit row, [`PostCommitEffects::push_close`]), and a consumer's
//! own sync revocations ([`PostCommitEffects::push_revocation`]: a room
//! eviction, `crate::room::queue_room_evict`, or a presence eviction or
//! withdrawal, `crate::presence::queue_presence_evict` and
//! `crate::presence::queue_presence_withdraw`). A commit drains everything in
//! order, a failed commit step runs only the revocations
//! ([`PostCommitEffects::run_revocations`]), and a rollback drops everything,
//! each revocation's captures with it (a presence eviction's publish fences,
//! released unevicted, and the request's record of them,
//! `PostCommitEffects::claim_fences`).
//! A revocation a consumer queues as a raw effect thunk
//! ([`PostCommitEffects::push`]) is not covered: a failed commit step drops
//! it with the other effects.
//!
//! ## Design choice: `Box<dyn FnOnce() -> BoxFuture>` queue
//!
//! Considered three shapes:
//!
//! 1. **Typed enum (`PostCommitEffect::AuditFanOut { event: Arc<...> }`,
//!    `PostCommitEffect::Broadcast { msg: String }`, ...)** — type-safe but
//!    rigid; every new effect kind requires a registry-side enum arm
//!    edit, which couples handlers to the framework crate.
//! 2. **`Box<dyn FnOnce() -> BoxFuture>`** — flexible, handlers
//!    construct the effect closure inline, registry-agnostic. Pays one
//!    Box per queued effect (cold path — credential mutations, not
//!    every request).
//! 3. **`Vec<JoinHandle<()>>`** — assumes every
//!    effect is already spawned. Defeats the "fire only if tx commits"
//!    contract because `tokio::spawn` is independent of the awaiting
//!    future.
//!
//! Choose **option 2** for the framework default. Consumers wanting
//! type-safe effects build domain-specific enums on top (e.g. a
//! consumer-side effect enum that closes over its audit listener
//! registry). The framework stays flexible without
//! prescribing a taxonomy.
//!
//! ## Drain shape: concurrent fan-out, on its own task
//!
//! [`PostCommitEffects::drain_all`] runs the queued futures **concurrently**
//! via [`futures::future::join_all`], each started in queue order. Effects that
//! need ordering past their start must be combined into one queued future
//! internally. Each runs under its own panic catch, so a panicking effect is
//! logged and its siblings — a queued close among them — still run
//! ([`PostCommitEffects::drain_all`] § Isolation).
//!
//! The fan-out runs on a spawned task that the drain awaits, so dropping the
//! dispatching future — an HTTP client that disconnects, a socket whose
//! in-flight dispatches are torn down — can't cancel effects whose
//! transaction already committed (a lost socket close would leave a revoked
//! session's socket open). Nor can a drop during the `COMMIT` round trip
//! itself: the owners of the drop — the serve loop for an HTTP request, the
//! WebSocket loop for a dispatch — wrap each in
//! `fuz_http::BackgroundWrites::finish_past_commit`, so a dispatch dropped
//! once `fuz_db::commit_checked` has started finishes on the tracker, its
//! drain included, rather than committing with its effects lost.
//!
//! The task is spawned through the queue's [`BackgroundWrites`] — the
//! server's one tracker, which the dispatcher takes from its audit emitter —
//! so a drain whose dispatching future was dropped is still counted in flight
//! and awaited by graceful shutdown's drain (bounded, and counted in its
//! give-up log), where shutdown's close-all ends a socket's loop and drops
//! its in-flight dispatches.

use std::collections::HashSet;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, PoisonError};

use futures::FutureExt;
use futures::future::BoxFuture;
use fuz_auth::{AuditNotifyFn, AuditPostCommit, ConnectionCloseTarget, ConnectionCloser};
use fuz_http::BackgroundWrites;
use fuz_realtime::PresenceSetId;

/// A single deferred side-effect.
///
/// `FnOnce` because each effect runs exactly once; `Send` so the queue
/// is movable across `await` points; `'static` because the effect must
/// outlive the request frame (consumers move owned data into the
/// closure).
pub type PostCommitEffect = Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>;

/// A revocation [`PostCommitEffects::push_revocation`] queues: sync, so
/// nothing can cancel it half-done.
pub type PostCommitRevocation = Box<dyn FnOnce() + Send>;

/// One entry of the queue: a deferred effect, or a revocation — a close, or
/// a consumer's own.
enum Queued {
    Effect(PostCommitEffect),
    Close(Arc<dyn ConnectionCloser>, ConnectionCloseTarget),
    Revocation(PostCommitRevocation),
}

impl Queued {
    /// The entry's kind, as a caught panic's log line names it.
    const fn kind(&self) -> &'static str {
        match self {
            Self::Effect(_) => "effect",
            Self::Close(..) => "close",
            Self::Revocation(_) => "revocation",
        }
    }
}

/// Log a drained entry's caught panic (the TS twin:
/// `post-commit side effect failed:`).
fn log_effect_panic(index: usize, kind: &'static str, panic: &(dyn std::any::Any + Send)) {
    tracing::error!(
        index,
        kind,
        panic = fuz_http::panic_message(panic),
        "post-commit side effect failed"
    );
}

/// FIFO queue of [`PostCommitEffect`]s and revocations, drained after the
/// request tx commits.
///
/// One ordered queue, as the TS twin's: [`Self::drain_all`] starts each entry
/// in queue order, so a revocation row's fan-out reaches the streams before
/// the close the emitter queued after it ends them.
///
/// `std::sync::Mutex` (not `tokio::sync::Mutex`) — the queue is mutated
/// from sync code (push) and drained from async code (`drain_all`);
/// critical sections are O(n) at most, with no `.await` inside.
///
/// Stored on [`super::ActionContext`] so handlers see the queue through
/// `&ctx.post_commit_effects` without `&mut ctx` propagating through every
/// handler signature.
pub struct PostCommitEffects {
    queue: Mutex<Vec<Queued>>,
    /// The tracker [`Self::drain_all`] spawns its fan-out on, so shutdown
    /// awaits a drain whose dispatching future was dropped.
    background_writes: Arc<BackgroundWrites>,
    /// The presence sets this request holds publish fences of
    /// (`crate::presence::queue_presence_evict`), so a second fence of one
    /// is refused instead of waiting on itself.
    fenced: Arc<Mutex<HashSet<PresenceSetId>>>,
}

/// A request's claim on presence sets it fences, made by
/// [`PostCommitEffects::claim_fences`]; dropping it, with the fences, takes
/// the sets back out of the request's record.
#[derive(Debug)]
pub(crate) struct FenceClaim {
    fenced: Arc<Mutex<HashSet<PresenceSetId>>>,
    set_ids: Vec<PresenceSetId>,
}

impl Drop for FenceClaim {
    fn drop(&mut self) {
        let mut fenced = self.fenced.lock().unwrap_or_else(PoisonError::into_inner);
        for set_id in &self.set_ids {
            fenced.remove(set_id);
        }
    }
}

impl std::fmt::Debug for PostCommitEffects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.queue.lock().map_or(0, |q| q.len());
        f.debug_struct("PostCommitEffects")
            .field("queued", &count)
            .finish_non_exhaustive()
    }
}

impl PostCommitEffects {
    /// Build an empty queue whose drain runs on `background_writes` — the
    /// server's tracker (`AuditEmitter::background_writes`), which graceful
    /// shutdown drains; a fresh one only where nothing shuts down (a test).
    #[must_use]
    pub fn new(background_writes: Arc<BackgroundWrites>) -> Self {
        Self {
            queue: Mutex::default(),
            background_writes,
            fenced: Arc::default(),
        }
    }

    /// Record `set_ids` as fenced by this request, all or none: the claim,
    /// or the first of them it already holds a fence of. One fence per set
    /// per request, since a fence isn't reentrant.
    pub(crate) fn claim_fences(
        &self,
        set_ids: &[PresenceSetId],
    ) -> Result<FenceClaim, PresenceSetId> {
        let mut fenced = self.fenced.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = set_ids.iter().find(|set_id| fenced.contains(*set_id)) {
            return Err(held.clone());
        }
        fenced.extend(set_ids.iter().cloned());
        drop(fenced);
        Ok(FenceClaim {
            fenced: Arc::clone(&self.fenced),
            set_ids: set_ids.to_vec(),
        })
    }

    /// Push a deferred effect onto the queue.
    ///
    /// The effect runs **only if** the request transaction commits. On
    /// rollback the queue is dropped without running.
    pub fn push(&self, effect: PostCommitEffect) {
        if let Ok(mut q) = self.queue.lock() {
            q.push(Queued::Effect(effect));
        }
    }

    /// Push a deferred effect built from a `FnOnce() -> Future` shape.
    ///
    /// Convenience for callers that don't want to spell the `Box` +
    /// `BoxFuture` ceremony.
    pub fn push_fn<F, Fut>(&self, f: F)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.push(Box::new(move || {
            let fut = f();
            Box::pin(fut)
        }));
    }

    /// Push a revocation close of `target` on `closer`: run after the request
    /// transaction commits, and also when its commit step fails
    /// ([`Self::run_revocations`]); dropped on a rollback.
    ///
    /// A close already queued on the same closer for an equal target is not
    /// queued again — a handler's close and its audit row's name the same one.
    pub fn push_close(&self, closer: &Arc<dyn ConnectionCloser>, target: ConnectionCloseTarget) {
        if let Ok(mut q) = self.queue.lock() {
            let queued = q.iter().any(|entry| {
                matches!(entry, Queued::Close(c, t) if Arc::ptr_eq(c, closer) && *t == target)
            });
            if !queued {
                q.push(Queued::Close(Arc::clone(closer), target));
            }
        }
    }

    /// Push a revocation: run after the request transaction commits, and also
    /// when its commit step fails ([`Self::run_revocations`]); dropped on a
    /// rollback (module doc).
    ///
    /// For what takes back authority held in memory that a landed commit
    /// revoked — a room eviction after a removal, or a withdrawal after a hide
    /// (`crate::room::queue_room_evict`, `crate::presence::queue_presence_evict`,
    /// `crate::presence::queue_presence_withdraw`) — where running it for a
    /// commit that didn't land is harmless. Never for an announcement: a
    /// broadcast must not tell of rows that may not exist. Sync, like a close,
    /// so a failed commit step runs it to the end.
    pub fn push_revocation(&self, revoke: impl FnOnce() + Send + 'static) {
        if let Ok(mut q) = self.queue.lock() {
            q.push(Queued::Revocation(Box::new(revoke)));
        }
    }

    /// Number of queued effects and revocations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.lock().map_or(0, |q| q.len())
    }

    /// `true` if no effects or revocations are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drain every queued effect and revocation and run them concurrently, on
    /// a task spawned through the queue's [`BackgroundWrites`] that this
    /// awaits.
    ///
    /// Each entry starts in queue order — a revocation runs when its turn
    /// comes, an effect is first polled then — and the effects are awaited
    /// together with [`futures::future::join_all`], so one slow effect doesn't
    /// block the others. Individual effects that need ordering past their
    /// start must be composed into one queued future before pushing. Dropping
    /// the returned future doesn't cancel the effects, and the tracker counts
    /// them until they end (see the module doc). An effect must never await
    /// the tracker's drain: it runs on a tracked task, where a drain returns
    /// at once (`BackgroundWrites::drain`), so it would wait for nothing.
    ///
    /// # Isolation
    ///
    /// One entry's panic stays its own, as the TS twin's
    /// `flush_post_commit_effects` runs each thunk in its own `try`. An entry
    /// that panics — an effect when called to build its future, or any entry
    /// while polled — is logged at `error` (`post-commit side effect failed`,
    /// naming its place in the queue, its kind, and the panic's message), and
    /// the rest still run: the later entries still start, and the other
    /// futures run to their end, so a panicking effect can't drop a queued
    /// close. The panic hook's own message still reaches stderr. The catch
    /// needs an unwinding panic: under `panic = "abort"` — this workspace's
    /// release profile, which its CLIs, daemon, and test stubs build with —
    /// any panic ends the process before a catch runs. The consumer
    /// workspaces that build spine servers set `panic = "unwind"`, where the
    /// isolation holds.
    pub async fn drain_all(&self) {
        let drained = self.take();
        if drained.is_empty() {
            return;
        }
        let task = self.background_writes.spawn(async move {
            // each entry started in queue order, under its own catch; an
            // effect's construction is a call that can panic too.
            // `AssertUnwindSafe`: after a panic nothing here touches the entry
            // or its future again
            let futures: Vec<_> = drained
                .into_iter()
                .enumerate()
                .filter_map(|(index, entry)| {
                    let kind = entry.kind();
                    let started = std::panic::catch_unwind(AssertUnwindSafe(|| {
                        let future: BoxFuture<'static, ()> = match entry {
                            Queued::Effect(effect) => effect(),
                            Queued::Close(closer, target) => Box::pin(async move {
                                closer.close_connections(&target);
                            }),
                            Queued::Revocation(revoke) => Box::pin(async move { revoke() }),
                        };
                        future
                    }));
                    match started {
                        Ok(future) => Some(async move {
                            if let Err(panic) = AssertUnwindSafe(future).catch_unwind().await {
                                log_effect_panic(index, kind, &*panic);
                            }
                        }),
                        Err(panic) => {
                            log_effect_panic(index, kind, &*panic);
                            None
                        }
                    }
                })
                .collect();
            futures::future::join_all(futures).await;
        });
        if let Err(e) = task.await {
            tracing::error!(
                error = %fuz_sys::cli::format_error_chain(&e),
                "post-commit effect task failed"
            );
        }
    }

    /// Run the queued revocations — the closes and the consumer's own — in
    /// queue order, and only those, emptying the queue: called when the
    /// commit step fails; the effects are dropped unrun. Returns how many
    /// revocations ran. Sync, like [`ConnectionCloser::close_connections`],
    /// so nothing can cancel it half-done.
    ///
    /// Each under its own panic catch, as in [`Self::drain_all`] § Isolation
    /// (the TS twin runs the kept revocations through the same per-thunk
    /// `try` as its flush): a panicking revocation is logged and the later
    /// ones still run, and it still counts as run.
    pub fn run_revocations(&self) -> usize {
        let mut ran = 0;
        for (index, entry) in self.take().into_iter().enumerate() {
            let kind = entry.kind();
            // `AssertUnwindSafe`: after a panic nothing here touches the entry
            let outcome = match entry {
                Queued::Close(closer, target) => std::panic::catch_unwind(AssertUnwindSafe(|| {
                    closer.close_connections(&target);
                })),
                Queued::Revocation(revoke) => std::panic::catch_unwind(AssertUnwindSafe(revoke)),
                Queued::Effect(_) => continue,
            };
            if let Err(panic) = outcome {
                log_effect_panic(index, kind, &*panic);
            }
            ran += 1;
        }
        ran
    }

    /// Clear the queue without running anything (called on rollback).
    pub fn clear(&self) {
        if let Ok(mut q) = self.queue.lock() {
            q.clear();
        }
    }

    fn take(&self) -> Vec<Queued> {
        self.queue
            .lock()
            .map_or_else(|_| Vec::new(), |mut q| std::mem::take(&mut *q))
    }
}

/// Bridge into [`fuz_auth::AuditEmitter::emit_in_tx`]: queue the
/// post-commit listener fan-out closure on this dispatcher's effect
/// queue.
///
/// When the request transaction commits, the dispatcher drains
/// `post_commit_effects` and the queued notify fires; on rollback the
/// queue is cleared and the notify never runs (matching the in-tx
/// audit row's fate). A queued close is a [`PostCommitEffects::push_close`].
impl AuditPostCommit for PostCommitEffects {
    fn queue_notify(&self, notify: AuditNotifyFn) {
        self.push(Box::new(move || notify()));
    }

    fn queue_close(&self, closer: &Arc<dyn ConnectionCloser>, target: ConnectionCloseTarget) {
        self.push_close(closer, target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn empty_queue_drains_cleanly() {
        let q = PostCommitEffects::new(Arc::default());
        assert!(q.is_empty());
        q.drain_all().await;
        assert!(q.is_empty());
    }

    #[tokio::test]
    async fn drain_runs_each_effect_once() {
        let q = PostCommitEffects::new(Arc::default());
        let counter = Arc::new(AtomicU32::new(0));
        for _ in 0..5 {
            let c = Arc::clone(&counter);
            q.push_fn(move || async move {
                c.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(q.len(), 5);
        q.drain_all().await;
        assert_eq!(counter.load(Ordering::SeqCst), 5);
        assert!(q.is_empty());
    }

    #[tokio::test]
    async fn a_dropped_drain_still_runs_its_effects() {
        // a client that disconnects mid-drain drops the dispatching future;
        // the committed transaction's effects must run anyway
        let writes = Arc::new(BackgroundWrites::default());
        let q = PostCommitEffects::new(Arc::clone(&writes));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let counter = Arc::new(AtomicU32::new(0));
        {
            let (started, release, counter) = (
                Arc::clone(&started),
                Arc::clone(&release),
                Arc::clone(&counter),
            );
            q.push_fn(move || async move {
                started.notify_one();
                release.notified().await;
                counter.fetch_add(1, Ordering::SeqCst);
            });
        }
        let drain = tokio::spawn(async move { q.drain_all().await });
        started.notified().await;
        drain.abort();
        assert!(drain.await.unwrap_err().is_cancelled());
        // shutdown's drain sees the orphaned fan-out in flight and waits on it
        assert_eq!(writes.inflight_count(), 1, "the tracker counts the effect");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), writes.drain())
                .await
                .is_err(),
            "the tracker's drain holds while the effect runs"
        );
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), writes.drain())
            .await
            .expect("the tracker's drain resolves once the effect ends");
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "the effect ran to completion"
        );
    }

    /// Records each close instead of closing anything.
    #[derive(Default)]
    struct RecordingCloser(Mutex<Vec<ConnectionCloseTarget>>);

    impl fuz_http::ShutdownCloser for RecordingCloser {
        fn close_all_connections(&self) -> usize {
            0
        }
        fn wait_closed(&self) -> fuz_http::ShutdownFuture<'_> {
            Box::pin(std::future::ready(()))
        }
    }

    impl ConnectionCloser for RecordingCloser {
        fn close_connections(&self, target: &ConnectionCloseTarget) -> usize {
            self.0.lock().unwrap().push(target.clone());
            1
        }
    }

    /// A queue holding one counted effect and one close, both through the
    /// [`AuditPostCommit`] bridge, as a revocation handler queues them.
    fn queue_with_a_close() -> (
        PostCommitEffects,
        Arc<AtomicU32>,
        Arc<RecordingCloser>,
        ConnectionCloseTarget,
    ) {
        let q = PostCommitEffects::new(Arc::default());
        let counter = Arc::new(AtomicU32::new(0));
        let c = Arc::clone(&counter);
        q.queue_notify(Box::new(move || {
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
            })
        }));
        let recording = Arc::new(RecordingCloser::default());
        let closer: Arc<dyn ConnectionCloser> = Arc::<RecordingCloser>::clone(&recording);
        let target = ConnectionCloseTarget::Account(uuid::Uuid::new_v4());
        fuz_auth::queue_connection_close(&q, &closer, target.clone());
        (q, counter, recording, target)
    }

    #[tokio::test]
    async fn a_drain_runs_the_closes_and_the_effects() {
        let (q, counter, recording, target) = queue_with_a_close();
        assert_eq!(q.len(), 2);
        q.drain_all().await;
        assert_eq!(*recording.0.lock().unwrap(), [target]);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        assert!(q.is_empty());
    }

    /// A first effect that panics — when called to build its future, or
    /// while polled after a yield — is logged naming its place and kind, and
    /// its siblings still run: the close queued after it, and an effect still
    /// pending when the panic lands (the TS twin's per-thunk `try`).
    #[tokio::test]
    async fn a_panicking_effect_leaves_its_siblings_running() {
        for on_poll in [false, true] {
            let q = PostCommitEffects::new(Arc::default());
            q.push(Box::new(move || {
                assert!(on_poll, "intentional effect call panic");
                Box::pin(async {
                    tokio::task::yield_now().await;
                    panic!("intentional effect poll panic");
                })
            }));
            let recording = Arc::new(RecordingCloser::default());
            let closer: Arc<dyn ConnectionCloser> = Arc::<RecordingCloser>::clone(&recording);
            let target = ConnectionCloseTarget::Account(uuid::Uuid::new_v4());
            q.push_close(&closer, target.clone());
            let counter = Arc::new(AtomicU32::new(0));
            let c = Arc::clone(&counter);
            q.push_fn(move || async move {
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
                c.fetch_add(1, Ordering::SeqCst);
            });

            let log = fuz_testing::LogCapture::start();
            q.drain_all().await;

            assert_eq!(*recording.0.lock().unwrap(), [target], "on_poll: {on_poll}");
            assert_eq!(counter.load(Ordering::SeqCst), 1, "on_poll: {on_poll}");
            let errors = log.at(tracing::Level::ERROR);
            assert_eq!(errors.len(), 1, "on_poll: {on_poll}: {errors:#?}");
            assert_eq!(errors[0].message, "post-commit side effect failed");
            assert_eq!(errors[0].field("index"), Some("0"), "{errors:#?}");
            assert_eq!(errors[0].field("kind"), Some("effect"), "{errors:#?}");
            let expected = if on_poll {
                "intentional effect poll panic"
            } else {
                "intentional effect call panic"
            };
            assert_eq!(errors[0].field("panic"), Some(expected), "{errors:#?}");
        }
    }

    /// A panicking close — a closer's own fault — is caught like an effect,
    /// and the effect queued after it still runs.
    #[tokio::test]
    async fn a_panicking_close_leaves_its_siblings_running() {
        struct PanickingCloser;
        impl fuz_http::ShutdownCloser for PanickingCloser {
            fn close_all_connections(&self) -> usize {
                0
            }
            fn wait_closed(&self) -> fuz_http::ShutdownFuture<'_> {
                Box::pin(std::future::ready(()))
            }
        }
        impl ConnectionCloser for PanickingCloser {
            fn close_connections(&self, _target: &ConnectionCloseTarget) -> usize {
                panic!("intentional close panic");
            }
        }
        let q = PostCommitEffects::new(Arc::default());
        let closer: Arc<dyn ConnectionCloser> = Arc::new(PanickingCloser);
        q.push_close(
            &closer,
            ConnectionCloseTarget::Account(uuid::Uuid::new_v4()),
        );
        let counter = Arc::new(AtomicU32::new(0));
        let c = Arc::clone(&counter);
        q.push_fn(move || async move {
            tokio::task::yield_now().await;
            c.fetch_add(1, Ordering::SeqCst);
        });

        let log = fuz_testing::LogCapture::start();
        q.drain_all().await;

        assert_eq!(counter.load(Ordering::SeqCst), 1);
        let errors = log.at(tracing::Level::ERROR);
        assert_eq!(errors.len(), 1, "{errors:#?}");
        assert_eq!(errors[0].field("kind"), Some("close"), "{errors:#?}");
        assert_eq!(errors[0].field("panic"), Some("intentional close panic"));
    }

    /// A panicking revocation on the failed-commit path is logged, and the
    /// close queued after it still runs.
    #[test]
    fn a_panicking_revocation_leaves_the_later_close_running() {
        let q = PostCommitEffects::new(Arc::default());
        q.push_revocation(|| panic!("intentional revocation panic"));
        let recording = Arc::new(RecordingCloser::default());
        let closer: Arc<dyn ConnectionCloser> = Arc::<RecordingCloser>::clone(&recording);
        let target = ConnectionCloseTarget::Account(uuid::Uuid::new_v4());
        q.push_close(&closer, target.clone());

        let log = fuz_testing::LogCapture::start();
        assert_eq!(q.run_revocations(), 2);

        assert_eq!(*recording.0.lock().unwrap(), [target]);
        let errors = log.at(tracing::Level::ERROR);
        assert_eq!(errors.len(), 1, "{errors:#?}");
        assert_eq!(errors[0].field("kind"), Some("revocation"), "{errors:#?}");
        assert_eq!(
            errors[0].field("panic"),
            Some("intentional revocation panic")
        );
    }

    #[tokio::test]
    async fn run_revocations_runs_only_the_closes() {
        // a failed commit step: the revocation may have landed, its broadcast
        // must not go out
        let (q, counter, recording, target) = queue_with_a_close();
        assert_eq!(q.run_revocations(), 1);
        q.clear();
        q.drain_all().await;
        assert_eq!(*recording.0.lock().unwrap(), [target], "closed once");
        assert_eq!(counter.load(Ordering::SeqCst), 0, "the effect never ran");
    }

    #[tokio::test]
    async fn clear_drops_the_closes_too() {
        let (q, counter, recording, _) = queue_with_a_close();
        q.clear();
        assert!(q.is_empty());
        q.drain_all().await;
        assert!(recording.0.lock().unwrap().is_empty());
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    /// Records each close as `"close"` into a log shared with the effects.
    struct OrderCloser(Arc<Mutex<Vec<&'static str>>>);

    impl fuz_http::ShutdownCloser for OrderCloser {
        fn close_all_connections(&self) -> usize {
            0
        }
        fn wait_closed(&self) -> fuz_http::ShutdownFuture<'_> {
            Box::pin(std::future::ready(()))
        }
    }

    impl ConnectionCloser for OrderCloser {
        fn close_connections(&self, _target: &ConnectionCloseTarget) -> usize {
            self.0.lock().unwrap().push("close");
            1
        }
    }

    #[tokio::test]
    async fn a_drain_runs_entries_in_queue_order() {
        let q = PostCommitEffects::new(Arc::default());
        let log = Arc::new(Mutex::new(Vec::new()));
        let effect_log = Arc::clone(&log);
        q.push_fn(move || async move {
            effect_log.lock().unwrap().push("effect");
        });
        let closer: Arc<dyn ConnectionCloser> = Arc::new(OrderCloser(Arc::clone(&log)));
        q.push_close(
            &closer,
            ConnectionCloseTarget::Account(uuid::Uuid::new_v4()),
        );
        q.drain_all().await;
        assert_eq!(*log.lock().unwrap(), ["effect", "close"]);
    }

    #[tokio::test]
    async fn push_close_queues_a_closer_and_target_once() {
        let q = PostCommitEffects::new(Arc::default());
        let recording = Arc::new(RecordingCloser::default());
        let closer: Arc<dyn ConnectionCloser> = Arc::<RecordingCloser>::clone(&recording);
        let other_recording = Arc::new(RecordingCloser::default());
        let other: Arc<dyn ConnectionCloser> = Arc::<RecordingCloser>::clone(&other_recording);
        let target = ConnectionCloseTarget::Account(uuid::Uuid::new_v4());
        q.push_close(&closer, target.clone());
        q.push_close(&closer, target.clone());
        q.push_close(&other, target.clone());
        assert_eq!(q.len(), 2, "the repeat on the same closer is dropped");
        q.drain_all().await;
        assert_eq!(*recording.0.lock().unwrap(), std::slice::from_ref(&target));
        assert_eq!(*other_recording.0.lock().unwrap(), [target]);
    }

    #[tokio::test]
    async fn revocations_run_on_a_commit_and_a_failed_commit_step_in_queue_order() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let queue = || {
            let q = PostCommitEffects::new(Arc::default());
            let closer: Arc<dyn ConnectionCloser> = Arc::new(OrderCloser(Arc::clone(&log)));
            let (first, effect, last) = (Arc::clone(&log), Arc::clone(&log), Arc::clone(&log));
            q.push_revocation(move || first.lock().unwrap().push("evict"));
            q.push_fn(move || async move {
                effect.lock().unwrap().push("effect");
            });
            q.push_close(
                &closer,
                ConnectionCloseTarget::Account(uuid::Uuid::new_v4()),
            );
            q.push_revocation(move || last.lock().unwrap().push("evict_again"));
            q
        };

        let committed = queue();
        assert_eq!(committed.len(), 4);
        committed.drain_all().await;
        assert_eq!(
            std::mem::take(&mut *log.lock().unwrap()),
            ["evict", "effect", "close", "evict_again"]
        );

        let failed = queue();
        assert_eq!(failed.run_revocations(), 3);
        assert!(failed.is_empty());
        failed.drain_all().await;
        assert_eq!(
            std::mem::take(&mut *log.lock().unwrap()),
            ["evict", "close", "evict_again"],
            "the effect never ran"
        );

        let rolled_back = queue();
        rolled_back.clear();
        rolled_back.drain_all().await;
        assert!(log.lock().unwrap().is_empty(), "a rollback runs nothing");
    }

    #[tokio::test]
    async fn clear_drops_effects_without_running() {
        let q = PostCommitEffects::new(Arc::default());
        let counter = Arc::new(AtomicU32::new(0));
        for _ in 0..3 {
            let c = Arc::clone(&counter);
            q.push_fn(move || async move {
                c.fetch_add(1, Ordering::SeqCst);
            });
        }
        q.clear();
        q.drain_all().await;
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }
}
