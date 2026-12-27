//! [`BaseServerEnv`] — the env vars every spine server reads the same way.
//!
//! The Rust twin of `fuz_app`'s `BaseServerEnv` (`server/env.ts`): the bind
//! pair (`HOST` / `PORT`), `DATABASE_URL`, `SECRET_FUZ_COOKIE_KEYS`,
//! `FUZ_ALLOWED_ORIGINS`, `FUZ_ALLOW_ORIGIN_WILDCARDS`,
//! `FUZ_BOOTSTRAP_TOKEN_PATH`, and the pool checkout bounds
//! (`FUZ_DB_CHECKOUT_TIMEOUT_MS`, `FUZ_DB_AUDIT_CHECKOUT_TIMEOUT_MS`).
//! `FUZ_TRUSTED_PROXIES`, the trusted-proxy list ([`TRUSTED_PROXIES_VAR`]), is
//! read here alone: a TS server states its list in code, as
//! `create_app_server`'s `proxy.trusted_proxies`. A consumer with vars of its
//! own reads them beside this through the same lookup and keeps them in its own
//! struct; the room ICE servers' (`FUZ_ICE_URLS`, `SECRET_FUZ_TURN_SECRET`,
//! `FUZ_TURN_TTL_SECONDS`) are read that way, by `fuz_actions::room::IceEnv`.
//!
//! Read through [`BaseServerEnv::from_vars`], which takes the var lookup, so a
//! test injects a map instead of mutating process env. The process env is
//! read through an [`EnvLookup`], which refuses a value that isn't UTF-8
//! rather than reading it as unset: `std::env::var(k).ok()` would boot a
//! non-UTF-8 `DATABASE_URL` boot-only, and drop any other var the same way.
//!
//! The rules, each fail-loud where a wrong value is security-consequential:
//!
//! - `FUZ_ALLOWED_ORIGINS` is required: absent, blank, or with any malformed
//!   entry, the read fails naming the var ([`crate::AllowedOrigins::parse`]).
//! - `FUZ_ALLOW_ORIGIN_WILDCARDS` is exactly `true` or `false` when set — any
//!   other value fails the read ([`crate::parse_allow_origin_wildcards`]). Only
//!   `true` lets a wildcard allowlist entry boot; the boot
//!   (`fuz_actions::server::create_app_backend`) refuses one otherwise.
//! - `FUZ_TRUSTED_PROXIES` is required: unset, blank, or with any malformed
//!   entry, the read fails naming the var. A wrong guess either way is silent —
//!   too few proxies and every client shares the proxy's address in the rate
//!   limits and the audit log, too many and a client picks its own — so the
//!   operator states it. `127.0.0.1,::1` is a server behind its own nginx; a
//!   value that parses to no entries (`,`) is the explicit opt-out: no
//!   `X-Forwarded-For` trust.
//! - `HOST` blank is unset. `PORT` must be a port in `1..=65535` when set
//!   ([`parse_port_var`]); a blank or `0` `PORT` is refused like any other
//!   malformed value, since a deploy template that rendered it empty or zero
//!   is a bug the server should not paper over with its default port or an
//!   ephemeral one.
//! - `DATABASE_URL` and `FUZ_BOOTSTRAP_TOKEN_PATH` blank are refused, not read
//!   as unset: a blank database URL would boot the server boot-only.
//! - A leading `~` in `FUZ_BOOTSTRAP_TOKEN_PATH` expands through
//!   [`fuz_sys::expand_tilde_checked`] over [`fuz_sys::home_dir`]. When it
//!   meets a home that is unusable (empty, relative, or not found) the read
//!   fails naming the var, never leaving a literal `~` to resolve under the
//!   cwd. The TS twin's `expand_tilde` has the same rule, over `HOME` alone.
//! - `FUZ_DB_CHECKOUT_TIMEOUT_MS` (default 5000) bounds the pool checkouts a
//!   request makes, and `FUZ_DB_AUDIT_CHECKOUT_TIMEOUT_MS` (default 30000)
//!   the checkout behind each of the audit emitter's pool writes, which no
//!   request waits on (a failure row is spawned). Each is a whole number of
//!   milliseconds in
//!   `1..=600000` when set; anything else, blank included, fails the read
//!   naming the var — there is no "0 = off" (the TS twin's `env_integer` takes
//!   decimal digits after at most one `+`, so `5e3` is refused there as it is
//!   here and for `PORT`).
//!
//! The cookie keys and database URL are carried as read; the keyring and the
//! pool are built from them by the server, which knows whether it needs them.

use std::env::VarError;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use fuz_sys::text::{quoted, truncate};

use crate::{AllowedOrigins, ParsedProxy};

/// The env var holding the origin allowlist ([`BaseServerEnv::allowed_origins`]).
pub const ALLOWED_ORIGINS_VAR: &str = "FUZ_ALLOWED_ORIGINS";

/// The env var holding the trusted-proxy list ([`BaseServerEnv::trusted_proxies`]).
pub const TRUSTED_PROXIES_VAR: &str = "FUZ_TRUSTED_PROXIES";

/// The env var bounding every request's pool checkout
/// ([`BaseServerEnv::db_checkout_timeout`]).
pub const DB_CHECKOUT_TIMEOUT_VAR: &str = "FUZ_DB_CHECKOUT_TIMEOUT_MS";

/// The env var bounding the checkout behind each audit pool write
/// ([`BaseServerEnv::db_audit_checkout_timeout`]).
pub const DB_AUDIT_CHECKOUT_TIMEOUT_VAR: &str = "FUZ_DB_AUDIT_CHECKOUT_TIMEOUT_MS";

/// The largest checkout timeout either var admits, in milliseconds (10 minutes).
pub const DB_CHECKOUT_TIMEOUT_MAX_MS: u64 = 600_000;

/// A var that failed to read: the message names the var and the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ServerEnvError(pub String);

/// A var lookup over a raw source (the process env by default) that reads a
/// value that isn't UTF-8 as unset for the reader and remembers the first such
/// var, so [`Self::finish`] refuses the read naming it.
///
/// It keeps the `Fn(&str) -> Option<String>` shape [`BaseServerEnv::from_vars`]
/// and a consumer's own reader take, so the test maps stay plain. A reader
/// over the process env goes through [`EnvLookup::read_process`]:
///
/// ```ignore
/// let env = EnvLookup::read_process(|get| MyEnv::from_vars(&get))?;
/// ```
#[derive(Debug)]
pub struct EnvLookup<F> {
    source: F,
    not_unicode: OnceLock<String>,
}

impl EnvLookup<fn(&str) -> Result<String, VarError>> {
    /// A lookup over the process env (`std::env::var`).
    #[must_use]
    pub fn process() -> Self {
        Self::new(|key| std::env::var(key))
    }

    /// Run `read` over the process env, then refuse the read if any var it
    /// looked up wasn't UTF-8 — that refusal outranks whatever `read`
    /// answered, so the operator sees the var the server couldn't read rather
    /// than a downstream symptom of it (a required var reported missing).
    ///
    /// # Errors
    ///
    /// [`ServerEnvError`] (into `E`) naming the first non-UTF-8 var, else
    /// `read`'s own error.
    pub fn read_process<T, E: From<ServerEnvError>>(
        read: impl FnOnce(&dyn Fn(&str) -> Option<String>) -> Result<T, E>,
    ) -> Result<T, E> {
        let lookup = Self::process();
        let value = read(&|key| lookup.get(key));
        lookup.finish()?;
        value
    }
}

impl<F: Fn(&str) -> Result<String, VarError>> EnvLookup<F> {
    /// A lookup over `source`, a raw read in `std::env::var`'s shape.
    pub const fn new(source: F) -> Self {
        Self {
            source,
            not_unicode: OnceLock::new(),
        }
    }

    /// The var's value, `None` when it's unset or not UTF-8 (the first such
    /// var is kept for [`Self::finish`]).
    pub fn get(&self, key: &str) -> Option<String> {
        match (self.source)(key) {
            Ok(value) => Some(value),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => {
                self.not_unicode.get_or_init(|| key.to_owned());
                None
            }
        }
    }

    /// Refuse the read if any var it looked up wasn't UTF-8.
    ///
    /// # Errors
    ///
    /// [`ServerEnvError`] naming the first non-UTF-8 var.
    pub fn finish(self) -> Result<(), ServerEnvError> {
        self.not_unicode.into_inner().map_or(Ok(()), |key| {
            Err(ServerEnvError(format!("{key}: not valid UTF-8")))
        })
    }
}

/// The env every spine server reads, validated.
///
/// `Debug` shows only whether `database_url` and `cookie_keys` are set — the
/// URL can carry the database password.
#[derive(Clone)]
pub struct BaseServerEnv {
    /// `DATABASE_URL`. Absent → the server runs boot-only (no database); a
    /// blank value is refused, not read as absent.
    pub database_url: Option<String>,
    /// `SECRET_FUZ_COOKIE_KEYS`, as read: `__`-separated cookie-signing keys.
    pub cookie_keys: Option<String>,
    /// `HOST`, `None` when unset or blank.
    pub host: Option<String>,
    /// `PORT`, `None` when unset.
    pub port: Option<u16>,
    /// `FUZ_ALLOWED_ORIGINS` — required, never empty.
    pub allowed_origins: AllowedOrigins,
    /// `FUZ_ALLOW_ORIGIN_WILDCARDS` — whether a wildcard entry in
    /// `allowed_origins` may boot ([`crate::admit_origin_wildcards`]); `false`
    /// when unset.
    pub allow_origin_wildcards: bool,
    /// `FUZ_TRUSTED_PROXIES` — required, empty only by `,`.
    pub trusted_proxies: Vec<ParsedProxy>,
    /// `FUZ_BOOTSTRAP_TOKEN_PATH`, `~` expanded; a blank value is refused, and
    /// so is a `~` with no usable home.
    pub bootstrap_token_path: Option<PathBuf>,
    /// `FUZ_DB_CHECKOUT_TIMEOUT_MS` — the bound on the pool checkouts a
    /// request makes; [`fuz_db::DEFAULT_CHECKOUT_TIMEOUT`] when unset. Audit
    /// pool writes use [`Self::db_audit_checkout_timeout`] instead.
    pub db_checkout_timeout: Duration,
    /// `FUZ_DB_AUDIT_CHECKOUT_TIMEOUT_MS` — the bound on the checkout behind
    /// each audit pool write; [`fuz_db::DEFAULT_AUDIT_CHECKOUT_TIMEOUT`] when
    /// unset. No request waits on one: a pool write (a failure row) is
    /// spawned, never awaited by its handler.
    pub db_audit_checkout_timeout: Duration,
}

impl std::fmt::Debug for BaseServerEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseServerEnv")
            .field("database_url_set", &self.database_url.is_some())
            .field("cookie_keys_set", &self.cookie_keys.is_some())
            .field("host", &self.host)
            .field("port", &self.port)
            .field("allowed_origins", &self.allowed_origins)
            .field("allow_origin_wildcards", &self.allow_origin_wildcards)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("bootstrap_token_path", &self.bootstrap_token_path)
            .field("db_checkout_timeout", &self.db_checkout_timeout)
            .field("db_audit_checkout_timeout", &self.db_audit_checkout_timeout)
            .finish()
    }
}

impl BaseServerEnv {
    /// Read and validate from `get`, a var lookup (an [`EnvLookup`]'s `get`
    /// in production, through [`Self::from_process`]; a map in tests).
    ///
    /// # Errors
    ///
    /// [`ServerEnvError`] naming the var, for an absent or malformed
    /// `FUZ_ALLOWED_ORIGINS`, a `FUZ_ALLOW_ORIGIN_WILDCARDS` other than `true`
    /// or `false`, an absent or malformed `FUZ_TRUSTED_PROXIES`, a `PORT` that is
    /// not a port in `1..=65535`, a checkout timeout that is not a whole number of milliseconds
    /// in `1..=600000`, a blank (empty or whitespace) `DATABASE_URL` or
    /// `FUZ_BOOTSTRAP_TOKEN_PATH` — set but blank is a templating slip, which
    /// read as unset would boot without a database — or a
    /// `FUZ_BOOTSTRAP_TOKEN_PATH` whose leading `~` meets an unusable home
    /// directory.
    pub fn from_vars(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ServerEnvError> {
        let port = get("PORT")
            .map(|value| parse_port_var("PORT", &value))
            .transpose()?;
        let allowed_origins = AllowedOrigins::parse(&get(ALLOWED_ORIGINS_VAR).unwrap_or_default())
            .map_err(|e| ServerEnvError(format!("{ALLOWED_ORIGINS_VAR}: {e}")))?;
        let allow_origin_wildcards =
            crate::parse_allow_origin_wildcards(get(crate::ALLOW_ORIGIN_WILDCARDS_VAR).as_deref())?;
        let var = TRUSTED_PROXIES_VAR;
        let Some(raw_proxies) = get(var).filter(|s| !s.trim().is_empty()) else {
            return Err(ServerEnvError(format!(
                "{var}: required: list the proxies in front of this server as comma-separated \
                 IPs or CIDRs (`127.0.0.1,::1` for nginx on the same host), or `,` for none"
            )));
        };
        let trusted_proxies = crate::parse_proxy_list(&raw_proxies)
            .map_err(|e| ServerEnvError(format!("{var}: {e}")))?;
        let database_url = non_blank(get, "DATABASE_URL")?;
        let bootstrap_token_path = parse_bootstrap_token_path(get)?;
        Ok(Self {
            database_url,
            cookie_keys: get("SECRET_FUZ_COOKIE_KEYS"),
            host: get("HOST").filter(|s| !s.trim().is_empty()),
            port,
            allowed_origins,
            allow_origin_wildcards,
            trusted_proxies,
            bootstrap_token_path,
            db_checkout_timeout: parse_checkout_timeout(
                get,
                DB_CHECKOUT_TIMEOUT_VAR,
                fuz_db::DEFAULT_CHECKOUT_TIMEOUT,
            )?,
            db_audit_checkout_timeout: parse_checkout_timeout(
                get,
                DB_AUDIT_CHECKOUT_TIMEOUT_VAR,
                fuz_db::DEFAULT_AUDIT_CHECKOUT_TIMEOUT,
            )?,
        })
    }

    /// Read and validate from the process env, through [`EnvLookup`].
    ///
    /// # Errors
    ///
    /// As [`Self::from_vars`], and [`ServerEnvError`] naming a var whose value
    /// isn't UTF-8, ahead of any other refusal.
    pub fn from_process() -> Result<Self, ServerEnvError> {
        EnvLookup::read_process(|get| Self::from_vars(&get))
    }

    /// The address to bind: `default_addr` when neither `HOST` nor `PORT` is
    /// set, else the pair with the missing half taken from `default_addr`. A
    /// set `HOST` resolves through `ToSocketAddrs` (`localhost`,
    /// `127.0.0.1`, ...), first address wins.
    ///
    /// # Errors
    ///
    /// [`ServerEnvError`] when `HOST` resolves to no address.
    pub fn bind_addr(&self, default_addr: SocketAddr) -> Result<SocketAddr, ServerEnvError> {
        let port = self.port.unwrap_or_else(|| default_addr.port());
        let Some(host) = &self.host else {
            return Ok(SocketAddr::new(default_addr.ip(), port));
        };
        (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| ServerEnvError(format!("HOST/PORT '{host}:{port}': {e}")))?
            .next()
            .ok_or_else(|| ServerEnvError(format!("HOST '{host}' resolved to no addresses")))
    }
}

/// A port var's value (`PORT`, or a consumer's own), trimmed: a port in
/// `1..=65535`.
///
/// Read as the TS twin's `env_integer({min: 1, max: 65535})` reads it. `0`
/// is refused rather than binding an ephemeral port — a templating
/// slip, not a choice.
///
/// # Errors
///
/// [`ServerEnvError`] naming `var` and the value, for a blank value, anything
/// but decimal digits after at most one `+`, or a port outside the range.
pub fn parse_port_var(var: &str, value: &str) -> Result<u16, ServerEnvError> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&port| port != 0)
        .ok_or_else(|| {
            ServerEnvError(format!(
                "{var}: expected a port in 1..=65535, got {}",
                env_value_excerpt(value)
            ))
        })
}

/// `FUZ_BOOTSTRAP_TOKEN_PATH`, `~` expanded, `None` when unset.
///
/// A blank value is refused, not read as unset. Public for a server that reads its own env
/// and builds [`BaseServerEnv`] by hand (zzz), so it reads the path by the
/// same rule.
///
/// # Errors
///
/// [`ServerEnvError`] naming the var for a blank value, or for a leading `~`
/// when the home directory is unusable.
pub fn parse_bootstrap_token_path(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<PathBuf>, ServerEnvError> {
    parse_bootstrap_token_path_with(get, fuz_sys::home_dir)
}

/// The core of [`parse_bootstrap_token_path`], with the home-directory lookup
/// injected.
fn parse_bootstrap_token_path_with(
    get: &impl Fn(&str) -> Option<String>,
    home_dir: impl FnOnce() -> Result<PathBuf, fuz_sys::HomeDirError>,
) -> Result<Option<PathBuf>, ServerEnvError> {
    let var = "FUZ_BOOTSTRAP_TOKEN_PATH";
    non_blank(get, var)?
        .map(|path| {
            fuz_sys::expand_tilde_checked(&path, home_dir)
                .map_err(|reason| ServerEnvError(format!("{var}: cannot expand `~`: {reason}")))
        })
        .transpose()
}

/// An optional var's value, refusing a blank one rather than reading it as
/// unset (the TS twin's `EnvNonBlankString`, whose blank is `trim`'s
/// whitespace).
fn non_blank(
    get: &impl Fn(&str) -> Option<String>,
    var: &str,
) -> Result<Option<String>, ServerEnvError> {
    match get(var) {
        Some(value) if value.trim().is_empty() => Err(ServerEnvError(format!(
            "{var}: blank: set a value or leave it unset"
        ))),
        value => Ok(value),
    }
}

/// The longest excerpt of a malformed env value an error quotes, in bytes.
const ENV_VALUE_EXCERPT_MAX: usize = 40;

/// A malformed env value for an error: quoted, escaped, and cut short, since
/// anything may have been pasted into it. Not for a secret.
///
/// Public for a server that reads vars of its own.
///
/// ```
/// use fuz_http::env_value_excerpt;
/// assert_eq!(env_value_excerpt("5\n"), r#""5\n""#);
/// assert!(env_value_excerpt(&"9".repeat(100)).ends_with(r#"9...""#));
/// ```
#[must_use]
pub fn env_value_excerpt(value: &str) -> String {
    quoted(&truncate(value, ENV_VALUE_EXCERPT_MAX))
}

/// Read a checkout-timeout var.
///
/// [`DB_CHECKOUT_TIMEOUT_VAR`] or [`DB_AUDIT_CHECKOUT_TIMEOUT_VAR`]: `default`
/// when unset, else a whole number of milliseconds from 1 to
/// [`DB_CHECKOUT_TIMEOUT_MAX_MS`], read the way `PORT` is (trimmed, then
/// parsed — a blank value is refused). Public for a server that reads its own
/// env and builds [`BaseServerEnv`] by hand (zzz).
///
/// # Errors
///
/// [`ServerEnvError`] naming `var` when the value is malformed or out of range.
pub fn parse_checkout_timeout(
    get: &impl Fn(&str) -> Option<String>,
    var: &str,
    default: Duration,
) -> Result<Duration, ServerEnvError> {
    let Some(value) = get(var) else {
        return Ok(default);
    };
    let ms = value
        .trim()
        .parse::<u64>()
        .map_err(|e| ServerEnvError(format!("{var}: {e}, got {}", env_value_excerpt(&value))))?;
    if !(1..=DB_CHECKOUT_TIMEOUT_MAX_MS).contains(&ms) {
        return Err(ServerEnvError(format!(
            "{var}: must be between 1 and {DB_CHECKOUT_TIMEOUT_MAX_MS} milliseconds, got {ms}"
        )));
    }
    Ok(Duration::from_millis(ms))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use std::net::IpAddr;

    use super::*;

    fn read(pairs: &[(&str, &str)]) -> Result<BaseServerEnv, ServerEnvError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        BaseServerEnv::from_vars(&|k| map.get(k).cloned())
    }

    /// `read` with a valid allowlist and proxy list added unless the pairs
    /// carry one.
    fn env(pairs: &[(&str, &str)]) -> BaseServerEnv {
        let mut pairs = pairs.to_vec();
        if !pairs.iter().any(|(k, _)| *k == "FUZ_ALLOWED_ORIGINS") {
            pairs.push(("FUZ_ALLOWED_ORIGINS", "http://localhost"));
        }
        if !pairs.iter().any(|(k, _)| *k == "FUZ_TRUSTED_PROXIES") {
            pairs.push(("FUZ_TRUSTED_PROXIES", ","));
        }
        read(&pairs).expect("the env reads")
    }

    const DEFAULT_ADDR: SocketAddr =
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 4041);

    /// A non-UTF-8 value reads as unset for the reader and refuses at
    /// `finish`, naming the first such var; a clean read finishes `Ok`.
    #[test]
    fn env_lookup_refuses_non_utf8() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let lookup = EnvLookup::new(|key: &str| match key {
            "DATABASE_URL" | "HOST" => Err(VarError::NotUnicode(OsString::from_vec(vec![0xff]))),
            "FUZ_ALLOWED_ORIGINS" => Ok("http://localhost".to_owned()),
            "FUZ_TRUSTED_PROXIES" => Ok(",".to_owned()),
            _ => Err(VarError::NotPresent),
        });
        let env = BaseServerEnv::from_vars(&|k| lookup.get(k)).expect("the env reads");
        assert!(env.database_url.is_none());
        assert_eq!(
            lookup.finish(),
            Err(ServerEnvError("DATABASE_URL: not valid UTF-8".to_owned()))
        );

        let clean = EnvLookup::new(|_: &str| Err(VarError::NotPresent));
        assert_eq!(clean.get("PORT"), None);
        assert_eq!(clean.finish(), Ok(()));
    }

    #[test]
    fn reads_the_canonical_var_names() {
        let env = env(&[
            ("DATABASE_URL", "postgres://localhost/x"),
            ("SECRET_FUZ_COOKIE_KEYS", "k"),
            ("HOST", "127.0.0.1"),
            ("PORT", "14041"),
            ("FUZ_ALLOWED_ORIGINS", "http://a.example, http://b.example"),
            ("FUZ_BOOTSTRAP_TOKEN_PATH", "/tmp/bt"),
        ]);
        assert_eq!(env.database_url.as_deref(), Some("postgres://localhost/x"));
        assert_eq!(env.cookie_keys.as_deref(), Some("k"));
        assert_eq!(
            env.bind_addr(DEFAULT_ADDR).unwrap(),
            "127.0.0.1:14041".parse::<SocketAddr>().unwrap()
        );
        let origins: Vec<&str> = env
            .allowed_origins
            .patterns()
            .iter()
            .map(crate::OriginPattern::as_str)
            .collect();
        assert_eq!(origins, ["http://a.example", "http://b.example"]);
        assert_eq!(env.bootstrap_token_path, Some(PathBuf::from("/tmp/bt")));
    }

    #[test]
    fn the_wildcard_flag_reads_strictly() {
        assert!(!env(&[]).allow_origin_wildcards);
        assert!(!env(&[("FUZ_ALLOW_ORIGIN_WILDCARDS", "false")]).allow_origin_wildcards);
        assert!(env(&[("FUZ_ALLOW_ORIGIN_WILDCARDS", "true")]).allow_origin_wildcards);
        for value in ["", "1", "TRUE", "yes"] {
            let error = read(&[
                ("FUZ_ALLOWED_ORIGINS", "http://localhost"),
                ("FUZ_ALLOW_ORIGIN_WILDCARDS", value),
            ])
            .expect_err(value);
            assert!(
                error.0.starts_with("FUZ_ALLOW_ORIGIN_WILDCARDS: "),
                "{value:?}: {error}"
            );
        }
        // reading the env refuses no wildcard: the boot does, flag in hand
        assert!(!env(&[("FUZ_ALLOWED_ORIGINS", "http://localhost:*")]).allow_origin_wildcards);
    }

    #[test]
    fn the_checkout_timeouts_default_and_read_like_port() {
        let defaults = env(&[]);
        assert_eq!(defaults.db_checkout_timeout, Duration::from_secs(5));
        assert_eq!(defaults.db_audit_checkout_timeout, Duration::from_secs(30));
        let set = env(&[
            ("FUZ_DB_CHECKOUT_TIMEOUT_MS", " 250 "),
            ("FUZ_DB_AUDIT_CHECKOUT_TIMEOUT_MS", "600000"),
        ]);
        assert_eq!(set.db_checkout_timeout, Duration::from_millis(250));
        assert_eq!(set.db_audit_checkout_timeout, Duration::from_secs(600));
        assert_eq!(
            env(&[("FUZ_DB_CHECKOUT_TIMEOUT_MS", "1")]).db_checkout_timeout,
            Duration::from_millis(1)
        );
        for var in [
            "FUZ_DB_CHECKOUT_TIMEOUT_MS",
            "FUZ_DB_AUDIT_CHECKOUT_TIMEOUT_MS",
        ] {
            for value in ["0", "-1", "abc", "600001", "", "  ", "5e3", "1.5"] {
                let error = read(&[
                    ("FUZ_ALLOWED_ORIGINS", "http://localhost"),
                    ("FUZ_TRUSTED_PROXIES", ","),
                    (var, value),
                ])
                .expect_err(value);
                assert!(
                    error.0.starts_with(&format!("{var}: ")),
                    "{value:?}: {error}"
                );
            }
        }
    }

    #[test]
    fn debug_redacts_the_database_url_and_cookie_keys() {
        let env = env(&[
            ("DATABASE_URL", "postgres://u:db-password-Xc7@db.internal/x"),
            ("SECRET_FUZ_COOKIE_KEYS", "cookie-secret-Qz9"),
        ]);
        let rendered = format!("{env:?}");
        for secret in ["db-password-Xc7", "db.internal", "cookie-secret-Qz9"] {
            assert!(!rendered.contains(secret), "{rendered}");
        }
        assert!(rendered.contains("database_url_set: true"), "{rendered}");
        assert!(rendered.contains("cookie_keys_set: true"), "{rendered}");
    }

    #[test]
    fn the_bind_falls_back_to_the_default_by_halves() {
        assert_eq!(env(&[]).bind_addr(DEFAULT_ADDR).unwrap(), DEFAULT_ADDR);
        assert_eq!(
            env(&[("HOST", "  ")]).bind_addr(DEFAULT_ADDR).unwrap(),
            DEFAULT_ADDR,
            "a blank HOST is unset"
        );
        assert_eq!(
            env(&[("PORT", "12345")]).bind_addr(DEFAULT_ADDR).unwrap(),
            SocketAddr::new(DEFAULT_ADDR.ip(), 12345)
        );
        assert_eq!(
            env(&[("HOST", "0.0.0.0")]).bind_addr(DEFAULT_ADDR).unwrap(),
            "0.0.0.0:4041".parse::<SocketAddr>().unwrap(),
            "the port half comes from the caller's default"
        );
        let other_default: SocketAddr = "127.0.0.1:4141".parse().unwrap();
        assert_eq!(
            env(&[("HOST", "127.0.0.1")])
                .bind_addr(other_default)
                .unwrap(),
            other_default
        );
    }

    /// The integer grammar the TS twin's `env_integer` holds (`env_schemas.ts`),
    /// row for row: trimmed of Unicode `White_Space`, then decimal digits after
    /// at most one `+`.
    #[test]
    fn port_vars_read_the_twin_integer_grammar() {
        for (value, port) in [
            ("80", 80),
            ("+80", 80),
            (" +80 ", 80),
            ("00080", 80),
            ("\t80\n", 80),
            ("\u{85}80\u{3000}", 80),
            ("65535", 65535),
        ] {
            assert_eq!(parse_port_var("PORT", value).ok(), Some(port), "{value:?}");
        }
        for value in [
            "",
            "  ",
            "0",
            "-0",
            "-1",
            "65536",
            "1_000",
            "5e3",
            "0x50",
            "8.0",
            "\u{feff}80",
            "٣",
            "++80",
        ] {
            let err = parse_port_var("PORT", value).expect_err(value);
            assert!(err.0.starts_with("PORT: "), "{value:?}: {err}");
            assert!(err.0.contains(&format!("{value:?}")), "{value:?}: {err}");
        }
        let long = parse_port_var("PORT", &"x".repeat(100)).expect_err("not a port");
        assert!(long.0.len() < 100, "{long}");
    }

    #[test]
    fn a_malformed_or_blank_port_is_refused() {
        for port in ["not-a-port", "", "  ", "70000", "0", " 0 "] {
            let err =
                read(&[("FUZ_ALLOWED_ORIGINS", "http://localhost"), ("PORT", port)]).unwrap_err();
            assert!(err.0.starts_with("PORT: "), "{port:?}: {err}");
        }
    }

    #[test]
    fn a_missing_or_malformed_allowlist_is_refused() {
        for value in [None, Some("  , "), Some("https://ok.example,null")] {
            let pairs: Vec<(&str, &str)> =
                value.map_or_default(|v| vec![("FUZ_ALLOWED_ORIGINS", v)]);
            let err = read(&pairs).unwrap_err();
            assert!(
                err.0.starts_with("FUZ_ALLOWED_ORIGINS: "),
                "{value:?}: {err}"
            );
        }
    }

    #[test]
    fn an_unset_or_blank_proxy_list_is_refused_naming_the_var() {
        for value in [None, Some(""), Some("  ")] {
            let mut pairs = vec![("FUZ_ALLOWED_ORIGINS", "http://localhost")];
            pairs.extend(value.map(|v| ("FUZ_TRUSTED_PROXIES", v)));
            let err = read(&pairs).unwrap_err();
            assert!(
                err.0.starts_with("FUZ_TRUSTED_PROXIES: required: "),
                "{value:?}: {err}"
            );
        }
    }

    #[test]
    fn the_proxy_list_reads_as_stated() {
        assert_eq!(
            env(&[("FUZ_TRUSTED_PROXIES", "127.0.0.1,::1")])
                .trusted_proxies
                .len(),
            2
        );
        assert_eq!(
            env(&[("FUZ_TRUSTED_PROXIES", "10.0.0.0/8")])
                .trusted_proxies
                .len(),
            1
        );
        assert!(
            env(&[("FUZ_TRUSTED_PROXIES", ",")])
                .trusted_proxies
                .is_empty(),
            "`,` is the explicit opt-out"
        );
    }

    #[test]
    fn a_malformed_proxy_list_is_refused_naming_the_var() {
        let err = read(&[
            ("FUZ_ALLOWED_ORIGINS", "http://localhost"),
            ("FUZ_TRUSTED_PROXIES", "not-an-ip"),
        ])
        .unwrap_err();
        assert!(err.0.starts_with("FUZ_TRUSTED_PROXIES: "), "{err}");
    }

    #[test]
    fn a_blank_database_url_or_bootstrap_token_path_is_refused() {
        for var in ["DATABASE_URL", "FUZ_BOOTSTRAP_TOKEN_PATH"] {
            for value in ["", "  "] {
                let err = read(&[
                    ("FUZ_ALLOWED_ORIGINS", "http://localhost"),
                    ("FUZ_TRUSTED_PROXIES", ","),
                    (var, value),
                ])
                .unwrap_err();
                assert!(
                    err.0.starts_with(&format!("{var}: blank")),
                    "{var}={value:?}: {err}"
                );
            }
        }
        // unset stays unset: boot-only, no bootstrap
        let unset = env(&[]);
        assert!(unset.database_url.is_none());
        assert!(unset.bootstrap_token_path.is_none());
    }

    /// A `~` token path with an unusable home refuses the boot naming the var,
    /// never a literal `~` in the cwd; any other path is read without
    /// consulting the home.
    #[test]
    fn a_tilde_bootstrap_token_path_needs_a_usable_home() {
        use fuz_sys::HomeDirError;

        let get = |path: &'static str| {
            move |key: &str| (key == "FUZ_BOOTSTRAP_TOKEN_PATH").then(|| path.to_owned())
        };
        for path in ["~/.app/token", "~"] {
            assert_eq!(
                parse_bootstrap_token_path_with(&get(path), || Err(HomeDirError::Empty)),
                Err(ServerEnvError(
                    "FUZ_BOOTSTRAP_TOKEN_PATH: cannot expand `~`: \
                     the home directory (HOME) is empty"
                        .to_owned()
                )),
                "{path}"
            );
        }
        let unreachable = || -> Result<PathBuf, HomeDirError> {
            panic!("home consulted for a path with no leading `~`")
        };
        assert_eq!(
            parse_bootstrap_token_path_with(&get("/abs/token"), unreachable),
            Ok(Some(PathBuf::from("/abs/token")))
        );
        assert_eq!(
            parse_bootstrap_token_path_with(&|_: &str| None, unreachable),
            Ok(None)
        );
    }

    #[test]
    fn the_bootstrap_token_path_expands_a_leading_tilde() {
        let Ok(home) = fuz_sys::home_dir() else {
            return; // no usable home: the read refuses instead
        };
        assert_eq!(
            env(&[("FUZ_BOOTSTRAP_TOKEN_PATH", "~/bt")]).bootstrap_token_path,
            Some(home.join("bt"))
        );
        assert_eq!(
            env(&[("FUZ_BOOTSTRAP_TOKEN_PATH", "~other/bt")]).bootstrap_token_path,
            Some(PathBuf::from("~other/bt")),
            "`~user` does not expand"
        );
    }
}
