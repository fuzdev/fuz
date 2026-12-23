//! A server binary's command line and its refusals to start, checked against
//! the real binary.
//!
//! Every run has an environment of its own, so a developer's never decides
//! what a server answers.

#![expect(
    clippy::expect_used,
    reason = "a test harness: a spawn fault panics loudly, and the in-tests carve-out doesn't reach a library module"
)]

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long a run may take before it counts as a server that started.
const EXIT_DEADLINE: Duration = Duration::from_secs(30);

/// A server binary's strict command line, for [`assert_server_argv`].
#[derive(Debug, Clone, Copy)]
pub struct ServerArgv<'a> {
    /// The binary's path: `env!("CARGO_BIN_EXE_<name>")`.
    pub bin: &'a str,
    /// What its usage starts with, the binary's name included.
    pub usage: &'a str,
    /// The command lines it refuses.
    pub refused: &'a [&'a [&'a str]],
}

/// Assert a server binary keeps `argv`.
///
/// `--help` and `-h` exit `0` with the usage on stdout. Each refused command
/// line exits `2` with an `error: ` line and the usage on stderr, nothing
/// before them and nothing on stdout. The environment is empty, so a server
/// that read it first would fail on that instead of printing its usage.
///
/// # Panics
///
/// When the binary can't be spawned, is still running after thirty seconds, or
/// any of the above doesn't hold.
#[track_caller]
pub fn assert_server_argv(argv: &ServerArgv<'_>) {
    let ServerArgv {
        bin,
        usage,
        refused,
    } = *argv;
    for flag in ["--help", "-h"] {
        let out = run(bin, &[flag], &[]);
        assert_eq!(out.status.code(), Some(0), "{bin} {flag}: {out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.starts_with(usage), "{bin} {flag}: {stdout}");
    }
    for args in refused {
        let out = run(bin, args, &[]);
        assert_eq!(out.status.code(), Some(2), "{bin} {args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.starts_with("error: "), "{bin} {args:?}: {stderr}");
        assert!(stderr.contains(usage), "{bin} {args:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{bin} {args:?}: nothing on stdout");
    }
}

/// [`assert_server_argv`] for a binary whose command line is
/// `fuz_actions::server::server_invocation`'s and no more, where no arguments
/// serve (`StartCommand::Implicit`).
///
/// `name` is the binary's name as its usage prints it.
///
/// # Panics
///
/// As [`assert_server_argv`].
#[track_caller]
pub fn assert_strict_server_argv(bin: &str, name: &str) {
    assert_server_argv(&ServerArgv {
        bin,
        usage: &format!("Usage: {name} [command]"),
        refused: &[&["strat"], &["--port", "1"], &["start", "extra"]],
    });
}

/// Run a server binary that refuses to start, or whose command fails, for a
/// reason the operator must fix: assert it exits `2`, and answer what it
/// printed to stderr.
///
/// `env` is its whole environment.
///
/// # Panics
///
/// When the binary can't be spawned, is still running after thirty seconds (it
/// started), or exits with anything but `2`.
#[must_use = "the exit code alone doesn't say why it refused"]
#[track_caller]
pub fn refused_server_start(bin: &str, args: &[&str], env: &[(&str, &str)]) -> String {
    let out = run(bin, args, env);
    assert_eq!(out.status.code(), Some(2), "{bin} {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[track_caller]
fn run(bin: &str, args: &[&str], env: &[(&str, &str)]) -> Output {
    run_within(bin, args, env, EXIT_DEADLINE)
}

#[track_caller]
fn run_within(bin: &str, args: &[&str], env: &[(&str, &str)], deadline: Duration) -> Output {
    let mut child = Command::new(bin)
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the server binary");
    // read as it runs, so a full pipe never blocks it
    let stdout = drain(child.stdout.take().expect("a piped stdout"));
    let stderr = drain(child.stderr.take().expect("a piped stderr"));
    let started = Instant::now();
    let exited = loop {
        if let Some(status) = child.try_wait().expect("wait for the server binary") {
            break Some(status);
        }
        if started.elapsed() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let status = exited.unwrap_or_else(|| {
        child.kill().expect("kill the server binary");
        child.wait().expect("reap the server binary")
    });
    let output = Output {
        status,
        stdout: stdout.join().expect("read its stdout"),
        stderr: stderr.join().expect("read its stderr"),
    };
    assert!(
        exited.is_some(),
        "{bin} {args:?}: still running after {deadline:?}: {output:?}"
    );
    output
}

fn drain(mut pipe: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut read = Vec::new();
        pipe.read_to_end(&mut read)
            .expect("read the server binary's output");
        read
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "still running after")]
    fn a_server_that_starts_anyway_fails_at_the_deadline() {
        let _ = run_within("/bin/sleep", &["30"], &[], Duration::from_millis(50));
    }
}
