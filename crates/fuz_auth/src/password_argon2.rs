//! Argon2id implementation of [`PasswordHasher`].
//!
//! OWASP defaults via `argon2::Argon2::default()`. Hashing runs on
//! `tokio::task::spawn_blocking` to avoid blocking the async runtime
//! (CPU-bound, ~50 ms / call).
//!
//! Every hash, and every verify of a hash on the production parameters, first
//! takes a permit from one process-wide gate sized to the machine's parallelism
//! (`ARGON2_GATE`). Each such call allocates its Argon2 memory (~19 MiB at the
//! defaults) on a blocking thread, and tokio's blocking pool grows to 512
//! threads, so without the bound a burst of concurrent signups or logins costs
//! a burst of memory no rate limiter caps (a limiter counts attempts, not
//! concurrent ones). The gate is a static rather than a hasher field because
//! every consumer builds its own [`Argon2idHasher`]; one process, one bound.
//!
//! The wait for a permit is bounded too: at most
//! [`ARGON2_QUEUE_PER_PERMIT`] callers per permit wait, each at most
//! [`ARGON2_WAIT_MAX`]. A caller past either is refused at once with
//! [`PasswordWorkBusy`] — the `503` a busy server answers — rather than
//! queueing without end behind a flood, every waiter holding its request.
//!
//! A verify refuses a stored hash whose parameters aren't the production
//! ones ([`DUMMY_HASH`]'s: Argon2id, v19, the OWASP cost, a 32-byte digest),
//! logged as the fault it is: a stored hash is trusted only as far as the
//! cost it names, so a weak one would verify cheaply and a huge `m` would
//! allocate whatever it asks. A cost change adds the previous set here.
//! Twin of the TS `auth/password_argon2.ts`.

use std::num::NonZeroUsize;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use argon2::password_hash::{
    PasswordHash, PasswordHasher as ArgonHasher, PasswordVerifier, SaltString,
};
use argon2::{Algorithm, Argon2, Params, Version};
use futures::future::{BoxFuture, FutureExt};
use tokio::sync::Semaphore;

use crate::password_hasher::{HashedPassword, PasswordHashError, PasswordHasher, PasswordWorkBusy};

/// How many callers may wait per permit of the Argon2 gate before a caller
/// is refused [`PasswordWorkBusy`]. Twin of the TS
/// `ARGON2_QUEUE_PER_PERMIT`.
pub const ARGON2_QUEUE_PER_PERMIT: usize = 4;

/// The longest a caller waits for an Argon2 permit before it is refused
/// [`PasswordWorkBusy`] — the rate limiters' own reservation wait. Twin of
/// the TS `ARGON2_WAIT_MAX_MS`.
pub const ARGON2_WAIT_MAX: Duration = Duration::from_secs(5);

/// A bound on concurrent Argon2 work and on the wait for it: `permits` in
/// flight, at most `max_waiting` callers waiting, each at most `wait_max`.
struct Argon2Gate {
    permits: Semaphore,
    waiting: AtomicUsize,
    max_waiting: usize,
    wait_max: Duration,
}

impl Argon2Gate {
    const fn new(permits: usize, max_waiting: usize, wait_max: Duration) -> Self {
        Self {
            permits: Semaphore::const_new(permits),
            waiting: AtomicUsize::new(0),
            max_waiting,
            wait_max,
        }
    }
}

/// A caller counted among a gate's waiters until it leaves by any path, a
/// dropped (cancelled) future included.
struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a> {
    /// Join the waiters, or `None` when `max` already wait.
    fn enter(waiting: &'a AtomicUsize, max: usize) -> Option<Self> {
        waiting
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(waiting))
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The process-wide Argon2 gate: one permit per available core
/// (`std::thread::available_parallelism`, 1 when unknown), and
/// [`ARGON2_QUEUE_PER_PERMIT`] waiters per permit.
///
/// More in flight than cores buys no throughput — each call is CPU-bound on
/// its own thread — and costs one Argon2 memory block per extra call. A
/// caller past the bound waits for a permit, within the gate's wait bounds;
/// it holds no database client while it waits (login and the password change
/// release theirs before the verify, signup hashes before it opens its
/// transaction).
static ARGON2_GATE: LazyLock<Argon2Gate> = LazyLock::new(|| {
    let permits = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    Argon2Gate::new(permits, permits * ARGON2_QUEUE_PER_PERMIT, ARGON2_WAIT_MAX)
});

/// Run `work` on the blocking pool once `gate` grants a permit.
///
/// The permit moves into the blocking closure and drops when `work` returns,
/// so the bound counts the CPU work itself: a caller whose future is dropped
/// mid-hash (a cancelled request) leaves the closure running and the permit
/// held until it finishes, rather than freeing a slot for another hash while
/// this one still runs.
///
/// # Errors
///
/// [`PasswordHashError::Busy`] when no permit is free and the gate's waiters
/// are full, or the wait ran past its bound; [`PasswordHashError::PermitsClosed`]
/// when the gate is closed (never, for [`ARGON2_GATE`]); or
/// [`PasswordHashError::Task`] when `work` did not complete — a panic, whose
/// payload the error carries.
async fn run_bounded<T, F>(gate: &'static Argon2Gate, work: F) -> Result<T, PasswordHashError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = if let Ok(permit) = gate.permits.try_acquire() {
        permit
    } else {
        let _waiting = Waiting::enter(&gate.waiting, gate.max_waiting).ok_or(PasswordWorkBusy)?;
        tokio::time::timeout(gate.wait_max, gate.permits.acquire())
            .await
            .map_err(|_| PasswordWorkBusy)?
            .map_err(PasswordHashError::PermitsClosed)?
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(PasswordHashError::Task)
}

/// Whether a parsed stored hash names the production parameters (the
/// module doc): Argon2id, v19, the OWASP `m`, `t` and `p`, no key id or
/// associated data, a 32-byte digest.
fn has_production_params(parsed: &PasswordHash<'_>) -> bool {
    let Ok(params) = Params::try_from(parsed) else {
        return false;
    };
    parsed.algorithm == Algorithm::Argon2id.ident()
        && parsed.version == Some(Version::V0x13.into())
        && params.m_cost() == Params::DEFAULT_M_COST
        && params.t_cost() == Params::DEFAULT_T_COST
        && params.p_cost() == Params::DEFAULT_P_COST
        && params.keyid().is_empty()
        && params.data().is_empty()
        && parsed
            .hash
            .is_some_and(|h| h.len() == Params::DEFAULT_OUTPUT_LEN)
}

/// Dummy Argon2 hash for enumeration prevention — run argon2 verify
/// against a known hash when the account doesn't exist so login timing
/// is consistent.
pub const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Argon2id hasher using OWASP-default parameters.
///
/// Cheap to clone (no
/// owned state beyond `Argon2::default()`'s internal pointer-to-static
/// params); typically held as `Arc<Argon2idHasher>` on the consumer's
/// auth state, then cast to `Arc<dyn PasswordHasher>`.
#[derive(Debug, Clone, Default)]
pub struct Argon2idHasher;

impl Argon2idHasher {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// Whether a stored hash parses and names the production parameters, logging
/// the fault when it doesn't.
fn stored_hash_is_production(hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        tracing::error!("stored password hash does not parse");
        return false;
    };
    if !has_production_params(&parsed) {
        tracing::error!("stored password hash names other than the production parameters");
        return false;
    }
    true
}

/// Verify `password` against a stored hash, refusing one that doesn't parse
/// or names other than the production parameters before any Argon2 work.
fn verify_production(password: &str, hash: &str) -> bool {
    if !stored_hash_is_production(hash) {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

impl PasswordHasher for Argon2idHasher {
    fn hash(
        &self,
        password: String,
    ) -> BoxFuture<'static, Result<HashedPassword, PasswordHashError>> {
        async move {
            run_bounded(&ARGON2_GATE, move || {
                let mut salt_bytes = [0u8; 16];
                getrandom::fill(&mut salt_bytes).map_err(PasswordHashError::Salt)?;
                let salt =
                    SaltString::encode_b64(&salt_bytes).map_err(PasswordHashError::Argon2)?;
                let argon2 = Argon2::default();
                let hash = argon2
                    .hash_password(password.as_bytes(), &salt)
                    .map_err(PasswordHashError::Argon2)?;
                Ok(HashedPassword::new(hash.to_string()))
            })
            .await?
        }
        .boxed()
    }

    fn verify(
        &self,
        password: String,
        hash: String,
    ) -> BoxFuture<'static, Result<bool, PasswordWorkBusy>> {
        async move {
            // refused before the gate, so a stored hash off the production
            // parameters takes no permit (the TS twin's order)
            if !stored_hash_is_production(&hash) {
                return Ok(false);
            }
            match run_bounded(&ARGON2_GATE, move || verify_production(&password, &hash)).await {
                Ok(valid) => Ok(valid),
                Err(PasswordHashError::Busy(busy)) => Err(busy),
                Err(e) => {
                    // Refused, as a wrong password is — and logged, since only a
                    // fault gets here.
                    tracing::error!(
                        error = %fuz_sys::cli::format_error_chain(&e),
                        "password verify did not complete"
                    );
                    Ok(false)
                }
            }
        }
        .boxed()
    }

    fn dummy_hash(&self) -> &'static str {
        DUMMY_HASH
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn in_flight_work_never_exceeds_the_permits() {
        static PERMITS: Argon2Gate = Argon2Gate::new(2, 64, Duration::from_secs(60));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        // Every call is spawned before any is awaited, so all twelve contend.
        let mut calls = Vec::new();
        for _ in 0..12 {
            let in_flight = Arc::clone(&in_flight);
            let peak = Arc::clone(&peak);
            calls.push(tokio::spawn(run_bounded(&PERMITS, move || {
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                in_flight.fetch_sub(1, Ordering::SeqCst);
            })));
        }
        for call in calls {
            call.await.unwrap().unwrap();
        }
        // At the bound, not under it: twelve 20 ms calls on a pool of 512
        // blocking threads overlap, so a peak of 1 would mean the bound
        // serialized the work rather than capping it.
        assert_eq!(peak.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_caller_holds_its_permit_until_the_work_ends() {
        static PERMITS: Argon2Gate = Argon2Gate::new(1, 64, Duration::from_secs(60));
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel::<()>();
        let caller = tokio::spawn(run_bounded(&PERMITS, move || {
            started_tx.send(()).unwrap();
            finish_rx.recv().unwrap();
        }));
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        // The request is cancelled mid-hash; the blocking work keeps running.
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(
            PERMITS.permits.try_acquire().is_err(),
            "the permit must stay with the running work, not the dropped caller"
        );
        finish_tx.send(()).unwrap();
        let permit = tokio::time::timeout(Duration::from_secs(5), PERMITS.permits.acquire())
            .await
            .expect("the permit frees once the work ends")
            .unwrap();
        drop(permit);
    }

    /// The PHC prefix production hashes carry: algorithm, version and cost.
    /// Spelled out rather than read off [`DUMMY_HASH`], so a drift of either
    /// fails. Twin of the TS `password.test.ts` literal.
    const PRODUCTION_PREFIX: &str = "$argon2id$v=19$m=19456,t=2,p=1$";

    /// The OWASP cost, and a 16-byte salt and a 32-byte digest.
    #[tokio::test]
    async fn a_production_hash_carries_the_pinned_parameters() {
        let hashed = Argon2idHasher::new()
            .hash("pinned-parameters-Qm4".to_owned())
            .await
            .unwrap();
        let phc = hashed.as_str();
        assert!(phc.starts_with(PRODUCTION_PREFIX), "{phc}");
        let parsed = PasswordHash::new(phc).unwrap();
        assert_eq!(parsed.hash.unwrap().len(), 32);
        let mut salt = [0u8; 16];
        assert_eq!(
            parsed.salt.unwrap().decode_b64(&mut salt).unwrap().len(),
            16
        );
    }

    /// The dummy verify must cost what a real one does: the same algorithm,
    /// parameters, and salt and digest lengths.
    #[test]
    fn the_dummy_hash_carries_the_production_parameters() {
        assert!(DUMMY_HASH.starts_with(PRODUCTION_PREFIX), "{DUMMY_HASH}");
        let parsed = PasswordHash::new(DUMMY_HASH).expect("the dummy parses");
        assert_eq!(parsed.hash.unwrap().len(), 32);
        assert_eq!(parsed.salt.unwrap().as_str().len(), 22);
        assert_eq!(Argon2idHasher::new().dummy_hash(), DUMMY_HASH);
    }

    #[tokio::test]
    async fn a_closed_semaphore_runs_nothing() {
        static PERMITS: Argon2Gate = Argon2Gate::new(1, 64, Duration::from_secs(60));
        PERMITS.permits.close();
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_in_work = Arc::clone(&ran);
        let result = run_bounded(&PERMITS, move || {
            ran_in_work.fetch_add(1, Ordering::SeqCst);
        })
        .await;
        assert!(
            matches!(result, Err(PasswordHashError::PermitsClosed(_))),
            "{result:?}"
        );
        assert_eq!(ran.load(Ordering::SeqCst), 0);
    }

    /// With the one permit held and the waiters full, a caller is refused at
    /// once and its work never runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_queue_refuses_at_once() {
        static GATE: Argon2Gate = Argon2Gate::new(1, 1, Duration::from_secs(60));
        let held = GATE.permits.try_acquire().unwrap();
        // the one waiter allowed
        let waiter = tokio::spawn(run_bounded(&GATE, || ()));
        while GATE.waiting.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_in_work = Arc::clone(&ran);
        let refused = run_bounded(&GATE, move || {
            ran_in_work.fetch_add(1, Ordering::SeqCst);
        })
        .await;
        assert!(
            matches!(refused, Err(PasswordHashError::Busy(_))),
            "{refused:?}"
        );
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        drop(held);
        waiter.await.unwrap().unwrap();
        assert_eq!(GATE.waiting.load(Ordering::SeqCst), 0, "the waiter left");
    }

    /// A waiter dropped while queued (a cancelled request) leaves the
    /// waiters, and its work never runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_waiter_leaves_the_waiters() {
        static GATE: Argon2Gate = Argon2Gate::new(1, 1, Duration::from_secs(60));
        let held = GATE.permits.try_acquire().unwrap();
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_in_work = Arc::clone(&ran);
        let waiter = tokio::spawn(run_bounded(&GATE, move || {
            ran_in_work.fetch_add(1, Ordering::SeqCst);
        }));
        while GATE.waiting.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert_eq!(GATE.waiting.load(Ordering::SeqCst), 0);
        drop(held);
        run_bounded(&GATE, || ()).await.unwrap();
        assert_eq!(ran.load(Ordering::SeqCst), 0);
    }

    /// A waiter past the wait bound is refused, and leaves the waiters.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wait_past_its_bound_is_refused() {
        static GATE: Argon2Gate = Argon2Gate::new(1, 4, Duration::from_millis(50));
        let held = GATE.permits.try_acquire().unwrap();
        let refused = run_bounded(&GATE, || ()).await;
        assert!(
            matches!(refused, Err(PasswordHashError::Busy(_))),
            "{refused:?}"
        );
        assert_eq!(GATE.waiting.load(Ordering::SeqCst), 0);
        drop(held);
        run_bounded(&GATE, || ()).await.unwrap();
    }

    /// A stored hash naming other than the production parameters is refused
    /// before any Argon2 work, the right password included: a weak one, and a
    /// huge `m` that would allocate whatever it asks.
    #[tokio::test]
    async fn a_stored_hash_off_the_production_parameters_is_refused() {
        let password = "off-parameters-Qm4";
        let salt = SaltString::encode_b64(&[7u8; 16]).unwrap();
        let weak = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(8, 1, 1, None).unwrap(),
        )
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string();
        let hasher = Argon2idHasher::new();
        assert_eq!(hasher.verify(password.to_owned(), weak).await, Ok(false));
        let huge = DUMMY_HASH.replace("m=19456", "m=4194304");
        assert!(!verify_production(password, &huge));
        let argon2i = DUMMY_HASH.replace("$argon2id$", "$argon2i$");
        assert!(!verify_production(password, &argon2i));
    }

    #[tokio::test]
    async fn hash_then_verify_round_trips_through_the_bound() {
        let hasher = Argon2idHasher::new();
        let hashed = hasher
            .hash("bounded-password-Qm4".to_owned())
            .await
            .unwrap();
        assert!(
            hasher
                .verify(
                    "bounded-password-Qm4".to_owned(),
                    hashed.as_str().to_owned()
                )
                .await
                .unwrap()
        );
        assert!(
            !hasher
                .verify(
                    "another-password-Qm4".to_owned(),
                    hashed.as_str().to_owned()
                )
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_panicking_task_carries_its_payload() {
        static PERMITS: Argon2Gate = Argon2Gate::new(1, 64, Duration::from_secs(60));
        let result = run_bounded(&PERMITS, || -> () { panic!("argon2 exploded") }).await;
        let error = result.expect_err("a panic is an error");
        assert!(matches!(error, PasswordHashError::Task(_)), "{error:?}");
        let chain = fuz_sys::cli::format_error_chain(&error);
        assert!(chain.contains("argon2 exploded"), "{chain}");
        assert!(
            PERMITS.permits.try_acquire().is_ok(),
            "the permit frees with the task"
        );
    }
}
