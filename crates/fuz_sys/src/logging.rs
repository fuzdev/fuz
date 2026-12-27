//! Process-wide logging initialization for fuz binaries.
//!
//! Gated behind the `logging` feature so consumers that don't install a
//! tracing subscriber (e.g. the `fuz` CLI) don't link the fmt
//! subscriber. Server/daemon binaries opt in with
//! `fuz_sys = { workspace = true, features = ["logging"] }`.
//!
//! ## Why non-blocking
//!
//! The default `tracing_subscriber::fmt()` writer writes synchronously
//! under `std::io::Stdout`'s lock. When whatever consumes stdout backs up
//! — a test harness's piped, undrained socket; a stalled `journald` — a
//! full stdout buffer blocks the writing worker mid-lock, and every other
//! tokio worker that logs parks behind it. On an async server that starves
//! the whole runtime: even lock-free routes like `/health` hang, because
//! `fuz_http` logs a line per request. Routing events through
//! `tracing_appender::non_blocking` — a background writer thread draining a
//! bounded, lossy channel — means logging can never block the runtime; it
//! drops lines under sustained overload instead.

use std::ffi::OsStr;

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;

use crate::text::{escape_message, escape_untrusted, truncate};

/// Most bytes of a refused `RUST_LOG` the warning shows, before it is escaped.
const RUST_LOG_EXCERPT_MAX: usize = 200;

/// Initialize a non-blocking stdout `tracing` subscriber.
///
/// Reads the filter from `RUST_LOG`, and uses `default_filter`
/// (e.g. `"info,zzz_server=info"`) when it is unset, empty, or holds no
/// directive (`RUST_LOG=,`), or when it doesn't parse, which one stderr line
/// says, naming the value. A misspelled level alone (`RUST_LOG=inof`) does
/// parse, as the name of a target. Formatted events go through a background
/// writer thread so logging never blocks the async runtime.
///
/// Idempotent-friendly: uses `try_init`, so a second call (e.g. across
/// repeated test-harness setups in one process) is a silent no-op rather
/// than a panic.
///
/// # Returns
///
/// The [`WorkerGuard`] for the background writer. **Hold it for the whole
/// process lifetime** — bind it in `main` (`let _log_guard = …;`) and let
/// it drop at exit. Dropping flushes buffered lines and stops the worker;
/// dropping it early silently discards logs.
//
// `WorkerGuard` is itself `#[must_use]`, so no attribute is needed here
// (a redundant one trips `clippy::double_must_use`).
pub fn init_non_blocking_stdout(default_filter: &str) -> WorkerGuard {
    let rust_log = std::env::var_os(EnvFilter::DEFAULT_ENV);
    let (filter, warning) = choose_filter(rust_log.as_deref(), default_filter);
    let (writer, guard) = tracing_appender::non_blocking(std::io::stdout());
    let initialized = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .try_init()
        .is_ok();
    // on stderr: the filter it falls back to may leave out a log line saying so
    if let Some(warning) = warning.filter(|_| initialized) {
        eprintln!("{warning}");
    }
    guard
}

/// The filter `rust_log`, the value of `RUST_LOG`, asks for: `default_filter`
/// when it is unset, empty, or holds no directive, and when it doesn't parse,
/// with a line saying so.
fn choose_filter(rust_log: Option<&OsStr>, default_filter: &str) -> (EnvFilter, Option<String>) {
    let Some(rust_log) = rust_log else {
        return (EnvFilter::new(default_filter), None);
    };
    let error = match rust_log.to_str() {
        Some(value) => match EnvFilter::builder().parse(value) {
            // an empty value, or one of only commas, parses to a filter with no
            // directive, which enables nothing
            Ok(filter) if filter.to_string().is_empty() => {
                return (EnvFilter::new(default_filter), None);
            }
            Ok(filter) => return (filter, None),
            Err(error) => escape_message(&error.to_string()),
        },
        None => "not valid UTF-8".to_owned(),
    };
    let value = truncate(&rust_log.to_string_lossy(), RUST_LOG_EXCERPT_MAX);
    let warning = format!(
        "ignoring RUST_LOG `{}`: {error}; using `{default_filter}`",
        escape_untrusted(&value)
    );
    (EnvFilter::new(default_filter), Some(warning))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    use super::choose_filter;

    fn choose(rust_log: Option<&[u8]>) -> (String, Option<String>) {
        let (filter, warning) = choose_filter(rust_log.map(OsStr::from_bytes), "info,app=debug");
        (filter.to_string(), warning)
    }

    /// An empty filter would log nothing, errors included, so a blank line in
    /// an env file, or a value of only separators, must not become one.
    #[test]
    fn an_unset_or_empty_rust_log_takes_the_default_silently() {
        for rust_log in [None, Some(&b""[..]), Some(b","), Some(b",,")] {
            let (filter, warning) = choose(rust_log);
            assert_eq!(filter, "app=debug,info", "{rust_log:?}");
            assert_eq!(warning, None, "{rust_log:?}");
        }
    }

    #[test]
    fn a_rust_log_that_parses_is_the_filter() {
        assert_eq!(choose(Some(b"warn")), ("warn".to_owned(), None));
    }

    #[test]
    fn a_rust_log_that_does_not_parse_is_named_and_replaced_by_the_default() {
        for (rust_log, shown) in [
            (&b"info,app=loud"[..], "info,app=loud"),
            // one line, whatever the value holds
            (b"app=\x1b[31m\nERROR", r"app=\u{1b}[31m\nERROR"),
            (b"info\xff", "info\u{fffd}"),
        ] {
            let (filter, warning) = choose(Some(rust_log));
            assert_eq!(filter, "app=debug,info");
            let warning = warning.unwrap();
            assert!(
                warning.starts_with(&format!("ignoring RUST_LOG `{shown}`: ")),
                "{warning}"
            );
            assert!(warning.ends_with("; using `info,app=debug`"), "{warning}");
            assert_eq!(warning.lines().count(), 1, "{warning}");
        }
    }
}
