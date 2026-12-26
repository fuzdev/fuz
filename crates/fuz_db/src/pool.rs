//! `deadpool_postgres` pool wrapper and the checked transaction commit.
//!
//! Builds a pool from a `postgres://` URL via [`create_pool`]. Consumers
//! check out clients with [`Pool::get`] (re-exported from
//! `deadpool_postgres`) and pass them to query functions that take
//! `&(impl deadpool_postgres::GenericClient + ?Sized)` — the same shape
//! works against a pooled client and its transaction, the two types that
//! implement the trait (`tokio_postgres` has a trait of the same name, which
//! neither does). This mirrors `fuz_app`'s `QueryDeps` convention without
//! introducing a trait abstraction layer.
//!
//! A transaction is opened on a checked-out client and committed with
//! [`commit_checked`], which refuses a transaction an earlier statement error
//! aborted rather than letting `COMMIT` roll it back silently:
//!
//! ```ignore
//! use fuz_db::{DbError, Pool, commit_checked};
//!
//! async fn write_pair(pool: &Pool) -> Result<(), DbError> {
//!     let mut client = pool.get().await?;
//!     let tx = client.transaction().await?;
//!     tx.execute("INSERT INTO foo (k) VALUES ($1)", &[&"a"]).await?;
//!     tx.execute("INSERT INTO bar (k) VALUES ($1)", &[&"a"]).await?;
//!     commit_checked(tx).await
//! }
//! ```
//!
//! An error that returns early drops the transaction, which rolls it back;
//! a caller that must act on the rollback's own failure calls
//! `tx.rollback()` explicitly. The caller keeps the client and the
//! transaction in its own scope, so it sequences work around the commit
//! itself — post-commit effects that run only on a successful commit, or
//! releasing the pooled client before a fan-out that takes its own.
//!
//! ## Checkout timeout
//!
//! Every checkout is bounded by [`PoolOptions::checkout_timeout`] (default
//! [`DEFAULT_CHECKOUT_TIMEOUT`], 5 s): the wait for a free client, the connect
//! of a new one, and the recycle check of an idle one each give up after it,
//! so `pool.get()` fails with a `deadpool_postgres::PoolError` instead of
//! queuing forever when the pool is exhausted or the server is unreachable.
//! A request surface answers that failure with a 503 (`fuz_http::db_unavailable`,
//! `db_unavailable_response`), and any failed query but a timed-out one or a
//! deadlock's victim on a checked-out client keeps its 500. A caller that must
//! wait longer than the pool's default — the audit emitter's pool writes —
//! checks out with `Pool::timeout_get` and its own
//! `deadpool_postgres::Timeouts`. Twin of the TS `fuz_app` `create_pg_pool`
//! (`connectionTimeoutMillis`).
//!
//! The steps are bounded one by one, so a checkout that waits and then
//! connects can take about twice the bound.
//!
//! ## Session timeouts
//!
//! Every connection the pool opens sets [`PoolOptions::session_timeouts`] at
//! startup: a statement that runs too long or waits too long for a lock fails
//! (`57014`, `55P03`), and a transaction left idle too long is ended by the
//! server, which closes its connection. They are set at startup rather than
//! with a `SET`, so they are what a `RESET` returns to, and here rather than on
//! the role, so `psql` and `pg_dump` run unbounded; a CLI over a pool
//! (`db-status`) is bounded as a server is. A pooler that refuses unknown
//! startup parameters (`PgBouncer`'s default) refuses the connection. A request
//! surface answers the first two with a 503 ([`crate::is_db_timeout_in_chain`]);
//! an idle transaction's end reaches the caller as a closed connection, a 500. The
//! migration runner exempts itself (`crate::migration`). Twin of the TS
//! `fuz_app` `create_pg_pool` (`session_timeouts`).

use std::num::NonZeroUsize;
use std::time::Duration;

use deadpool_postgres::{Config, PoolConfig, Runtime, SslMode, Timeouts};
use tokio_postgres::NoTls;
use tokio_postgres::config::{ChannelBinding, SslMode as UrlSslMode, SslNegotiation};
use tokio_postgres::error::SqlState;

use crate::error::DbError;

/// Connection pool type. Re-export of `deadpool_postgres::Pool` — the
/// concrete type is part of the public API (concrete types fine, no
/// traits needed).
pub type Pool = deadpool_postgres::Pool;

/// Pooled client checked out from a [`Pool`].
pub type PoolClient = deadpool_postgres::Client;

/// Default bound on one pool checkout — the wait for a free client, a new
/// client's connect, an idle client's recycle check. Twin of the TS
/// `DEFAULT_DB_CHECKOUT_TIMEOUT_MS`.
pub const DEFAULT_CHECKOUT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default bound on the checkout behind one of the audit emitter's pool writes.
///
/// Longer than [`DEFAULT_CHECKOUT_TIMEOUT`], so a saturated pool that sheds
/// requests with a 503 does not also drop the failure rows recording them.
/// Twin of the TS `DEFAULT_DB_AUDIT_CHECKOUT_TIMEOUT_MS`.
pub const DEFAULT_AUDIT_CHECKOUT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default cap on a pool's clients.
///
/// Fixed, so a server's concurrency doesn't
/// follow the host's CPU count (deadpool's default). The TS `create_pg_pool`
/// sets no cap of its own, so the two pools' sizes differ.
pub const DEFAULT_POOL_MAX_SIZE: NonZeroUsize = NonZeroUsize::new(16).unwrap();

/// The bounds Postgres holds a pooled session to (module doc, "Session
/// timeouts").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTimeouts {
    /// `statement_timeout`: the longest one statement runs, lock waits included.
    pub statement: Duration,
    /// `lock_timeout`: the longest one lock wait.
    pub lock: Duration,
    /// `idle_in_transaction_session_timeout`: the longest a transaction waits
    /// for its client's next statement.
    pub idle_in_transaction: Duration,
}

/// Default [`SessionTimeouts`]. Twin of the TS `DEFAULT_DB_SESSION_TIMEOUTS`.
pub const DEFAULT_SESSION_TIMEOUTS: SessionTimeouts = SessionTimeouts {
    statement: Duration::from_secs(30),
    lock: Duration::from_secs(10),
    idle_in_transaction: Duration::from_secs(30),
};

impl SessionTimeouts {
    /// The startup `options` that set these.
    fn startup_options(&self) -> String {
        format!(
            "-c statement_timeout={} -c lock_timeout={} -c idle_in_transaction_session_timeout={}",
            timeout_ms(self.statement),
            timeout_ms(self.lock),
            timeout_ms(self.idle_in_transaction),
        )
    }
}

/// `timeout` as the milliseconds of a Postgres timeout setting: at least 1,
/// since 0 turns the timeout off, and at most the settings' `int4` maximum.
fn timeout_ms(timeout: Duration) -> i32 {
    i32::try_from(timeout.as_millis())
        .unwrap_or(i32::MAX)
        .max(1)
}

/// Options for [`create_pool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolOptions {
    /// Bound on every checkout: the wait for a free client, the connect of a
    /// new one, and the recycle check of an idle one (module doc, "Checkout
    /// timeout").
    pub checkout_timeout: Duration,
    /// Most clients the pool opens; a checkout past it waits for one to come
    /// back, up to `checkout_timeout`.
    pub max_size: NonZeroUsize,
    /// The bounds Postgres holds each of the pool's sessions to (module doc,
    /// "Session timeouts").
    pub session_timeouts: SessionTimeouts,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            checkout_timeout: DEFAULT_CHECKOUT_TIMEOUT,
            max_size: DEFAULT_POOL_MAX_SIZE,
            session_timeouts: DEFAULT_SESSION_TIMEOUTS,
        }
    }
}

/// The `deadpool_postgres::Timeouts` one checkout bound sets.
///
/// The same value for the wait, the create, and the recycle step. Shared by [`create_pool`]
/// and callers that check out with their own bound (`Pool::timeout_get`).
#[must_use]
pub const fn checkout_timeouts(timeout: Duration) -> Timeouts {
    Timeouts {
        wait: Some(timeout),
        create: Some(timeout),
        recycle: Some(timeout),
    }
}

/// Build a connection pool from a `postgres://` URL.
///
/// Parses the URL into a `tokio_postgres::Config`, then translates it
/// into `deadpool_postgres::Config`. The connection is `NoTls`: the spine
/// assumes a co-located Postgres (localhost TCP or a Unix socket), so a
/// remote-DB deployment needs TLS added here first. A URL that requires TLS
/// (`sslmode=require`, `sslnegotiation=direct`, `channel_binding=require`) is
/// refused rather than dialed in plaintext, and so is one that sets `options`,
/// which the pool sets itself (module doc, "Session timeouts"). Every checkout
/// is bounded by `options.checkout_timeout` (module doc, "Checkout timeout").
///
/// # Errors
///
/// - [`DbError::InvalidUrl`] when the URL fails `tokio_postgres::Config`
///   parsing, requires TLS, or sets `options`.
/// - [`DbError::PoolBuild`] when `deadpool_postgres::Config::create_pool`
///   fails.
pub fn create_pool(database_url: &str, options: &PoolOptions) -> Result<Pool, DbError> {
    pool_config_with_options(database_url, options)?
        .create_pool(Some(Runtime::Tokio1), NoTls)
        .map_err(|e| DbError::PoolBuild(format!("{e}")))
}

/// [`pool_config`] plus the pool settings [`create_pool`] applies.
fn pool_config_with_options(database_url: &str, options: &PoolOptions) -> Result<Config, DbError> {
    let url_config = parse_url(database_url)?;
    refuse_tls_requirement(&url_config)?;
    refuse_options(&url_config)?;
    let mut cfg = pool_config(database_url)?;
    cfg.pool = Some(PoolConfig {
        timeouts: checkout_timeouts(options.checkout_timeout),
        max_size: options.max_size.get(),
        ..PoolConfig::default()
    });
    cfg.options = Some(options.session_timeouts.startup_options());
    Ok(cfg)
}

fn parse_url(database_url: &str) -> Result<tokio_postgres::Config, DbError> {
    database_url
        .parse()
        .map_err(|e: tokio_postgres::Error| DbError::InvalidUrl(format!("{e}")))
}

/// Refuse a URL that requires TLS.
///
/// The pool dials `NoTls` and the reduction drops these settings, so each would
/// otherwise connect in plaintext while the URL says it can't.
fn refuse_tls_requirement(config: &tokio_postgres::Config) -> Result<(), DbError> {
    let required = if matches!(config.get_ssl_mode(), UrlSslMode::Require) {
        "sslmode=require"
    } else if matches!(config.get_ssl_negotiation(), SslNegotiation::Direct) {
        "sslnegotiation=direct"
    } else if matches!(config.get_channel_binding(), ChannelBinding::Require) {
        "channel_binding=require"
    } else {
        return Ok(());
    };
    Err(DbError::InvalidUrl(format!(
        "{required} is refused: connections are made without TLS"
    )))
}

/// Refuse a URL that sets the startup `options`, which the pool's session
/// timeouts would replace.
fn refuse_options(config: &tokio_postgres::Config) -> Result<(), DbError> {
    if config.get_options().is_none() {
        return Ok(());
    }
    Err(DbError::InvalidUrl(
        "database URL parameter options is refused: the pool sets it".to_owned(),
    ))
}

/// Parse `database_url` and reduce it to the `deadpool_postgres::Config`
/// [`create_pool`] dials — the one reduction, which `db-status` also renders its
/// `url:` line from so the line names the server actually dialed.
///
/// Carries the **first** host and the **first** port, the user, the database
/// name, and the password; further hosts and ports (a host list, a `?host=`
/// or `?port=` query parameter, which tokio-postgres appends) and `hostaddr`
/// are dropped. With no host at all, deadpool falls back to its default
/// Unix-socket directories.
///
/// # Errors
///
/// Returns [`DbError::InvalidUrl`] when the URL fails `tokio_postgres::Config`
/// parsing. A URL that requires TLS or sets `options` still reduces: only
/// dialing it is refused.
pub(crate) fn pool_config(database_url: &str) -> Result<Config, DbError> {
    let pg_config = parse_url(database_url)?;

    let mut cfg = Config::new();
    if let Some(host) = pg_config.get_hosts().first() {
        match host {
            tokio_postgres::config::Host::Tcp(h) => cfg.host = Some(h.clone()),
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(p) => {
                cfg.host = Some(p.to_string_lossy().into_owned());
            }
        }
    }
    if let Some(port) = pg_config.get_ports().first() {
        cfg.port = Some(*port);
    }
    if let Some(user) = pg_config.get_user() {
        cfg.user = Some(user.to_owned());
    }
    if let Some(dbname) = pg_config.get_dbname() {
        cfg.dbname = Some(dbname.to_owned());
    }
    if let Some(password) = pg_config.get_password() {
        cfg.password = Some(String::from_utf8_lossy(password).into_owned());
    }
    cfg.ssl_mode = Some(SslMode::Disable);
    Ok(cfg)
}

/// Commit a transaction, refusing one an earlier statement error aborted.
///
/// `PostgreSQL` answers `COMMIT` on an aborted transaction with a rollback and
/// no error — the command tag reads `ROLLBACK` — and `tokio_postgres` discards
/// the tag, so a plain `tx.commit()` returns `Ok` for a transaction whose
/// writes were all thrown away. That happens whenever code inside the
/// transaction swallows a failed statement (`let _ = tx.execute(..)`) and
/// carries on: every later statement fails `25P02`, and the commit looks
/// successful. A caller that reports success or runs post-commit side effects
/// on that `Ok` would announce state that never existed.
///
/// The guard is a `SELECT 1` probe ahead of the `COMMIT`: in an aborted
/// transaction it fails `25P02` (`in_failed_sql_transaction`), and the
/// transaction is rolled back and reported as [`DbError::TransactionAborted`].
/// That costs one extra round trip per commit; the zero-round-trip forms are
/// out of reach — the driver exposes neither the `COMMIT` command tag
/// (`SimpleQueryMessage::CommandComplete` carries only a row count) nor the
/// `ReadyForQuery` transaction status, and sending the probe and `COMMIT` in
/// one query string would leave `deadpool_postgres::Transaction` believing
/// the transaction still open, so its drop would issue a stray `ROLLBACK`.
///
/// A deliberate recovery — `ROLLBACK TO SAVEPOINT` after a failed statement —
/// leaves the transaction healthy, so the probe passes and the commit runs.
///
/// It marks the [`crate::CommitWatch`] in scope as it starts, so a request
/// dropped from here on is finished rather than cancelled by whoever owns
/// the drop (`crate::commit_watch`'s module doc).
///
/// # Errors
///
/// - [`DbError::TransactionAborted`] when the transaction was aborted; it has
///   been rolled back. This is a bug in the code that ran inside it, which
///   swallowed the statement error that aborted it.
/// - [`DbError::Postgres`] when the probe fails for another reason (the
///   transaction is rolled back, best effort): the `COMMIT` was never sent.
/// - [`DbError::CommitFailed`] when the `COMMIT` itself fails — a deferred
///   constraint or a serialization failure, which `PostgreSQL` reports as an
///   error, or a connection lost before its answer, when it may have landed.
pub async fn commit_checked(tx: deadpool_postgres::Transaction<'_>) -> Result<(), DbError> {
    // from here a drop no longer rolls the transaction back for certain: the
    // owner of a scoped request finishes it instead (`crate::commit_watch`)
    crate::commit_watch::mark_commit_started();
    if let Err(probe_err) = tx.batch_execute("SELECT 1").await {
        if let Err(rollback_err) = tx.rollback().await {
            let error: &(dyn std::error::Error + 'static) = &rollback_err;
            tracing::warn!(error, "db tx rollback failed");
        }
        return Err(
            if probe_err.code() == Some(&SqlState::IN_FAILED_SQL_TRANSACTION) {
                DbError::TransactionAborted(probe_err)
            } else {
                DbError::Postgres(probe_err)
            },
        );
    }
    tx.commit().await.map_err(DbError::CommitFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_checkout_timeout_is_five_seconds() {
        assert_eq!(
            PoolOptions::default().checkout_timeout,
            Duration::from_secs(5)
        );
        assert_eq!(DEFAULT_CHECKOUT_TIMEOUT, Duration::from_secs(5));
    }

    /// A URL that says the connection is encrypted must not connect in
    /// plaintext; the modes that tolerate plaintext still do.
    #[test]
    fn a_url_requiring_tls_is_refused() {
        for param in [
            "sslmode=require",
            "sslnegotiation=direct",
            "channel_binding=require",
        ] {
            let error = create_pool(
                &format!("postgres://u:hunter2@localhost/db?{param}"),
                &PoolOptions::default(),
            )
            .expect_err(param);
            assert!(matches!(error, DbError::InvalidUrl(_)), "{error:?}");
            let text = error.to_string();
            assert!(text.contains(param), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
        }
        for url in [
            "postgres://u@localhost/db",
            "postgres://u@localhost/db?sslmode=disable",
            "postgres://u@localhost/db?sslmode=prefer",
        ] {
            create_pool(url, &PoolOptions::default()).expect(url);
        }
    }

    /// The pool's own startup `options` would replace a URL's with no word of it.
    #[test]
    fn a_url_setting_options_is_refused() {
        for url in [
            "postgres://u:hunter2@localhost/db?options=-c%20search_path%3Dapp",
            "postgres://u:hunter2@localhost/db?options=",
        ] {
            let error = create_pool(url, &PoolOptions::default()).expect_err(url);
            assert!(matches!(error, DbError::InvalidUrl(_)), "{error:?}");
            let text = error.to_string();
            assert!(
                text.contains("database URL parameter options is refused: the pool sets it"),
                "{text}"
            );
            assert!(!text.contains("hunter2"), "{text}");
        }
    }

    #[test]
    fn the_pool_size_is_the_option() {
        let url = "postgres://u@localhost/db";
        let pool = create_pool(url, &PoolOptions::default()).unwrap();
        assert_eq!(pool.status().max_size, 16);
        let options = PoolOptions {
            max_size: NonZeroUsize::new(3).unwrap(),
            ..PoolOptions::default()
        };
        assert_eq!(create_pool(url, &options).unwrap().status().max_size, 3);
    }

    #[test]
    fn pool_config_sets_the_session_timeouts_at_startup() {
        let options = |session_timeouts| {
            pool_config_with_options(
                "postgres://u@localhost/db",
                &PoolOptions {
                    session_timeouts,
                    ..PoolOptions::default()
                },
            )
            .unwrap()
            .options
            .unwrap()
        };
        assert_eq!(
            options(DEFAULT_SESSION_TIMEOUTS),
            "-c statement_timeout=30000 -c lock_timeout=10000 \
             -c idle_in_transaction_session_timeout=30000"
        );
        // 0 would turn each off
        assert_eq!(
            options(SessionTimeouts {
                statement: Duration::ZERO,
                lock: Duration::from_micros(1),
                idle_in_transaction: Duration::MAX,
            }),
            "-c statement_timeout=1 -c lock_timeout=1 \
             -c idle_in_transaction_session_timeout=2147483647"
        );
    }

    #[test]
    fn pool_config_bounds_every_checkout_step() {
        let timeout = Duration::from_millis(250);
        let cfg = pool_config_with_options(
            "postgres://u@localhost/db",
            &PoolOptions {
                checkout_timeout: timeout,
                ..PoolOptions::default()
            },
        )
        .unwrap();
        let timeouts = cfg.pool.unwrap().timeouts;
        assert_eq!(timeouts.wait, Some(timeout));
        assert_eq!(timeouts.create, Some(timeout));
        assert_eq!(timeouts.recycle, Some(timeout));
    }
}
