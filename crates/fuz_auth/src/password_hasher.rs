//! `PasswordHasher` capability trait.
//!
//! Cold-path capability (Argon2id is ~50 ms per call by design — vtable
//! cost is invisible). The trait exists so unit tests can swap in a
//! fast no-op hasher; production binds [`crate::password_argon2::Argon2idHasher`].
//!
//! Held as `Arc<dyn PasswordHasher>` on the consumer's auth state.

use thiserror::Error;

/// Hashed password bytes. Newtype so call sites can't confuse a hash
/// with a raw password. `Debug` redacts it — an argon2 hash is an offline
/// guessing target.
#[derive(Clone)]
pub struct HashedPassword(String);

impl std::fmt::Debug for HashedPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HashedPassword")
            .field(&"<redacted>")
            .finish()
    }
}

impl HashedPassword {
    #[must_use]
    pub const fn new(hash: String) -> Self {
        Self(hash)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

/// The process's password work is at capacity.
///
/// Every permit is taken and the wait queue is full, or the wait ran past
/// its bound (`password_argon2`'s module doc). Answered as the flat `503`
/// `service_unavailable` (`fuz_http::db_unavailable_response`'s body), and
/// charged to no rate-limit bucket: the request never reached the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("password work at capacity")]
pub struct PasswordWorkBusy;

/// Why [`PasswordHasher::hash`] produced no hash.
///
/// Callers branch on one variant, [`Self::Busy`] (a `503`); any other is an
/// internal failure, answered and audited as one, so those variants exist
/// for the log. No
/// variant carries the password or a hash.
///
/// The argon2, password-hash, and getrandom errors implement
/// `std::error::Error` only under their `std` feature, which this crate
/// doesn't enable, so their text rides in the message rather than
/// `#[source]`; the tokio errors stay in `source()`.
#[derive(Debug, Error)]
pub enum PasswordHashError {
    /// The OS random source failed to fill the salt.
    #[error("salt generation failed: {0}")]
    Salt(getrandom::Error),

    /// The hashing library refused: encoding the salt or hashing the
    /// password.
    #[error("argon2 hashing failed: {0}")]
    Argon2(argon2::password_hash::Error),

    /// The Argon2 cost parameters were refused as invalid.
    #[error("argon2 parameters invalid: {0}")]
    Params(argon2::Error),

    /// The bound on concurrent hashing work is closed, so no permit can be
    /// taken.
    #[error("argon2 permits unavailable")]
    PermitsClosed(#[source] tokio::sync::AcquireError),

    /// The blocking task running the hash did not complete: it panicked, or
    /// the runtime shut down and cancelled it.
    #[error("argon2 task failed")]
    Task(#[source] tokio::task::JoinError),

    /// The work was refused at admission ([`PasswordWorkBusy`]).
    #[error(transparent)]
    Busy(#[from] PasswordWorkBusy),
}

/// Password hashing capability.
///
/// Implementations must run on a blocking-friendly executor — Argon2id
/// is CPU-bound (~50 ms / call) and would block the async runtime if
/// invoked synchronously on the request thread. The contract is:
/// implementations spawn onto `tokio::task::spawn_blocking` (or
/// equivalent) internally before doing CPU work.
///
/// **Object-safe** — consumed as `Arc<dyn PasswordHasher>`. Methods
/// return `BoxFuture` because RPITIT doesn't yet support `dyn` on
/// stable Rust; the boxing cost is invisible against the ~50ms Argon2
/// hash.
pub trait PasswordHasher: Send + Sync {
    /// Hash a raw password. Boxed future for `dyn`-trait compatibility.
    ///
    /// # Errors
    ///
    /// [`PasswordHashError`] when no hash was produced.
    fn hash(
        &self,
        password: String,
    ) -> futures::future::BoxFuture<'static, Result<HashedPassword, PasswordHashError>>;

    /// Verify a raw password against a stored hash. Boxed future for
    /// `dyn`-trait compatibility.
    ///
    /// `Ok(true)` on match, `Ok(false)` on any failure (parse error, a stored
    /// hash outside the accepted parameters, wrong password, executor panic).
    ///
    /// # Errors
    ///
    /// [`PasswordWorkBusy`] when the work was refused at admission; the
    /// caller answers `503` and charges no rate-limit bucket.
    fn verify(
        &self,
        password: String,
        hash: String,
    ) -> futures::future::BoxFuture<'static, Result<bool, PasswordWorkBusy>>;

    /// A pre-computed dummy hash used for timing-equalization on the
    /// login enumeration-prevention path (matches `fuz_app`'s
    /// `DUMMY_HASH`).
    fn dummy_hash(&self) -> &'static str;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_password_debug_redacts_the_hash() {
        let hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaC1Ld3o5";
        let rendered = format!("{:?}", HashedPassword::new(hash.to_owned()));
        assert!(!rendered.contains("aGFzaC1Ld3o5"), "{rendered}");
        assert_eq!(rendered, r#"HashedPassword("<redacted>")"#);
    }
}
