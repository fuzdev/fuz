//! The error types of a config eval and the messages they print.

use crate::envelope::{EvalFailure, ProtocolViolation};
use crate::pin::{GroProblem, PinCacheDirProblem};
use crate::run_as::{DropBasis, DroppedTo, RunAsProblem};

#[cfg(doc)]
use crate::{
    EvalErrorKind, EvalRequest, MAX_STDOUT_SIZE, PinnedGro, TIMEOUT_GRACE, establish_cache_dir,
    gro_blake3,
};

/// Why the config's trust root could not be settled, so the eval was refused
/// before `gro` ran (crate docs § The trust root).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustRootProblem {
    /// Every user can write the config's own directory (its `o+w` bit), so what
    /// sits beside the config — a `package.json`, a `node_modules` — is not the
    /// operator's to vouch for.
    WorldWritableConfigDir,
    /// Every user can write the config file itself (its `o+w` bit, read from the
    /// canonical file), so what it holds is not the operator's to vouch for.
    WorldWritableConfigFile,
    /// A `package.json` in the walk up from the config can't be read or isn't
    /// valid: a link to nothing, a path through a non-directory, not a regular
    /// file, unreadable, too large, not a JSON object, or a `"name"` or `"type"`
    /// that isn't a string. Whether it is a type marker decides the root, so it is
    /// not skipped.
    InvalidPackageJson,
    /// The walk stopped below a directory, for this reason, before it found a
    /// `package.json` that sets the config's project. gro's own walk would go
    /// on past it, into a directory this process doesn't trust.
    WalkStopped(WalkStop),
    /// The walk reached the filesystem root with no `package.json` that sets the
    /// config's project; gro evaluates only a project's own module.
    NoProject,
}

/// Why the trust root's walk stopped below a directory
/// ([`TrustRootProblem::WalkStopped`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkStop {
    /// Every user can write it (its `o+w` bit), whoever owns it.
    WorldWritable,
    /// A user other than the walk's owners holds it, or its owner can't be read.
    OtherOwner,
}

/// Errors from a one-shot config eval.
///
/// Thin (variants only) — a binary consumer wraps these and adds the
/// `.hint()`/`.exit_code()` helpers (see the fuz-stack Rust error conventions).
/// Display interpolates the detail, text `gro` wrote escaped, so a consumer
/// that surfaces these directly (`error.to_string()`) loses nothing.
#[derive(Debug, thiserror::Error)]
pub enum EvalError {
    /// The config file couldn't be resolved on disk (canonicalization failed).
    #[error("config not found: {path} ({source})")]
    ConfigNotFound {
        /// The config path as given by the caller.
        path: String,
        /// The underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// The canonical config path isn't UTF-8, which `gro` refuses as an
    /// argument. Refused before the spawn.
    #[error("the config path {path} is not UTF-8, which gro can't take as an argument")]
    ConfigPathNotUtf8 {
        /// The canonical path, lossily decoded.
        path: String,
    },

    /// The config's trust root could not be settled (crate docs § The trust
    /// root), so the eval was refused before `gro` ran.
    #[error("{}", trust_root_message(path, *problem, offending, reason))]
    TrustRoot {
        /// The config's absolute path.
        path: String,
        /// What is wrong.
        problem: TrustRootProblem,
        /// The directory or `package.json` at fault.
        offending: String,
        /// What is wrong with it: a directory's or the config's mode, why a
        /// `package.json` can't be used, or why the walk stopped.
        reason: String,
    },

    /// Who `gro` would run as refuses the eval (crate docs § Who it runs as):
    /// root with no user to drop to, an unusable `SUDO_GID`, a drop that keeps
    /// root's group, a project that is the target user's home, or one the
    /// dropped user can't reach. Refused before the pin and the spawn.
    #[error("{}", run_as_message(path, root, problem))]
    RunAs {
        /// The config's absolute path.
        path: String,
        /// The trust root.
        root: String,
        /// What refuses it.
        problem: RunAsProblem,
    },

    /// `gro` evaluated and reported a failure (`ok: false`): a throwing config,
    /// an import that didn't resolve, a value that isn't data, a read outside
    /// the box, its own timeout. [`EvalFailure::kind`] is the contract to branch
    /// on; the message is gro's report, for a person.
    #[error("{}", eval_failure_message(path, failure, stderr))]
    Eval {
        /// The evaluated config's absolute path.
        path: String,
        /// What gro reported.
        failure: Box<EvalFailure>,
        /// gro's captured stderr: the config's console output, and gro's own
        /// diagnostics.
        stderr: String,
    },

    /// `gro` didn't exit within [`EvalRequest::timeout`] plus
    /// [`TIMEOUT_GRACE`], so its process group was killed. A run gro stopped at
    /// its own timeout is an [`EvalError::Eval`] of kind
    /// [`EvalErrorKind::Timeout`] instead.
    #[error("config evaluation timed out for {path}: gro did not exit, so it was killed")]
    Timeout {
        /// The evaluated config's absolute path.
        path: String,
    },

    /// `gro` wrote more stdout than [`MAX_STDOUT_SIZE`],
    /// so its process group was killed at the cap.
    #[error("config evaluation output exceeded {limit} bytes for {path}")]
    OutputTooLarge {
        /// The evaluated config's absolute path.
        path: String,
        /// The stdout byte cap that was exceeded.
        limit: u64,
    },

    /// `gro`'s stdout and exit code aren't an envelope this reader accepts
    /// (crate docs § The envelope). Nothing it wrote is used.
    #[error("{}", protocol_message(path, violation, stderr))]
    Protocol {
        /// The evaluated config's absolute path.
        path: String,
        /// What failed.
        violation: Box<ProtocolViolation>,
        /// gro's captured stderr.
        stderr: String,
    },

    /// `gro` exited with a code other than `0`, `1`, or `2`, or was ended by a
    /// signal: a crash, whatever its stdout holds.
    #[error("{}", crashed_message(path, status, stderr))]
    GroCrashed {
        /// The evaluated config's absolute path.
        path: String,
        /// How it ended, as the platform describes it (`exit status: 101`,
        /// `signal: 6 (SIGABRT)`).
        status: String,
        /// gro's captured stderr.
        stderr: String,
    },

    /// An IO error reading the trust root's walk, or communicating with the
    /// `gro` process.
    #[error("config evaluation IO error: {0}")]
    Io(#[source] std::io::Error),

    /// `gro` wrote stdout that isn't UTF-8 (an envelope is UTF-8 JSON).
    #[error("gro wrote non-UTF-8 output for {path}")]
    NotUtf8 {
        /// The evaluated config's absolute path.
        path: String,
    },

    /// `gro` can't be pinned or run: it is missing, a symlink, not a
    /// regular file, a script or other non-ELF file, set-user-ID or
    /// set-group-ID, or it was written while
    /// being hashed or between the pin and the spawn; or it can't be exec'd
    /// through `/proc/self/fd` because `/proc` doesn't reach it (`pin` module
    /// docs).
    #[error("{}", gro_unusable_message(path, *problem))]
    GroUnusable {
        /// The path as given.
        path: String,
        /// What is wrong with it.
        problem: GroProblem,
    },

    /// Opening, stating, or reading gro failed for a reason
    /// [`EvalError::GroUnusable`] doesn't name.
    #[error("could not read gro at {path}: {source}")]
    GroIo {
        /// The path as given.
        path: String,
        /// The underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// The expected `gro` pin isn't a blake3 as [`gro_blake3`] writes one: 64
    /// lowercase hex characters. Refused before the binary is opened.
    #[error(
        "the expected gro pin {} is not a blake3 (64 lowercase hex characters)",
        fuz_sys::text::quoted(&fuz_sys::text::truncate(pin, 80))
    )]
    InvalidPin {
        /// The pin as given.
        pin: String,
    },

    /// `gro`'s blake3 is not its expected pin.
    #[error("gro at {path} does not match its pin: expected blake3 {expected}, found {actual}")]
    PinMismatch {
        /// The path as given.
        path: String,
        /// The pin the caller expected.
        expected: String,
        /// The blake3 of the bytes at the path.
        actual: String,
    },

    /// The pin cache directory breaks its rule ([`establish_cache_dir`]).
    #[error("{}", pin_cache_dir_message(path, *problem, source.as_ref()))]
    PinCacheDir {
        /// The directory as given.
        path: String,
        /// The rule it breaks.
        problem: PinCacheDirProblem,
        /// The filesystem error behind it, where there is one.
        #[source]
        source: Option<std::io::Error>,
    },

    /// Spawning a pinned `gro` through its held descriptor failed
    /// ([`PinnedGro::spawn_error`]).
    #[error("{}", gro_spawn_message(path, *dropped_to, source))]
    GroSpawn {
        /// The path as given.
        path: String,
        /// The user and group the spawn dropped to from root, if it did.
        dropped_to: Option<DroppedTo>,
        /// The spawn error.
        #[source]
        source: std::io::Error,
    },
}

/// The hint every refusal of a path that isn't gro itself carries.
const GRO_PATH_HINT: &str = "the path must be gro itself, not a wrapper script \
                                or a link to it";

/// The message of [`EvalError::GroUnusable`].
fn gro_unusable_message(path: &str, problem: GroProblem) -> String {
    match problem {
        GroProblem::NotFound => format!("gro at {path} does not exist"),
        GroProblem::Symlink => {
            format!("gro at {path} is a symlink; {GRO_PATH_HINT}")
        }
        GroProblem::NotRegularFile => {
            format!("gro at {path} is not a regular file; {GRO_PATH_HINT}")
        }
        GroProblem::Script => format!(
            "gro at {path} is a script, which can't run through the descriptor its pin \
             was verified on; {GRO_PATH_HINT}"
        ),
        GroProblem::NotElf => {
            format!("gro at {path} is not an ELF binary; {GRO_PATH_HINT}")
        }
        GroProblem::SetId => format!(
            "gro at {path} is set-user-ID or set-group-ID, so it would not run with the \
             ids it is spawned with; clear the bits (chmod u-s,g-s)"
        ),
        GroProblem::ProcUnavailable => format!(
            "gro at {path} can't be run: it is exec'd through /proc/self/fd, which \
             does not reach it here; mount /proc"
        ),
        GroProblem::ChangedWhileHashing => format!(
            "gro at {path} changed while it was being hashed, so its pin can't be \
             checked; retry once nothing is writing it"
        ),
        GroProblem::ChangedSincePin => format!(
            "gro at {path} changed after its pin was checked, so it was not run; \
             retry once nothing is writing it"
        ),
    }
}

/// The message of [`EvalError::PinCacheDir`].
fn pin_cache_dir_message(
    path: &str,
    problem: PinCacheDirProblem,
    source: Option<&std::io::Error>,
) -> String {
    let what = match problem {
        PinCacheDirProblem::Uncreatable => "could not be created (its parent must exist)",
        PinCacheDirProblem::Symlink => "is a symlink",
        PinCacheDirProblem::NotDirectory => "is not a directory",
        PinCacheDirProblem::OtherOwner => "belongs to another user",
        PinCacheDirProblem::Unreadable => "could not be inspected",
        PinCacheDirProblem::Unopenable => "could not be opened as a directory",
        PinCacheDirProblem::Unrestrictable => {
            "is reachable by other users and could not be \
                                               restricted to 0700"
        }
    };
    let detail = source.map_or_default(|source| format!(" ({source})"));
    format!("refused the gro pin cache directory {path}: it {what}{detail}")
}

/// The message of [`EvalError::GroSpawn`]. The held descriptor is an ELF file
/// and `/proc` was checked at the pin, so `ENOENT` from `execve` means the
/// loader it names is missing.
fn gro_spawn_message(path: &str, dropped_to: Option<DroppedTo>, source: &std::io::Error) -> String {
    let user = dropped_to.map_or_default(|to| format!(" as uid {} (gid {})", to.uid, to.gid));
    match source.kind() {
        std::io::ErrorKind::NotFound => format!(
            "could not run gro at {path}{user} ({source}): the dynamic loader it names \
             is missing; {GRO_PATH_HINT}, built for this system"
        ),
        std::io::ErrorKind::PermissionDenied if dropped_to.is_some() => format!(
            "could not run gro at {path}{user}: {source}; the user it drops to from \
             root needs execute permission on the binary"
        ),
        _ => format!("could not run gro at {path}{user}: {source}"),
    }
}

/// The message of [`EvalError::TrustRoot`].
fn trust_root_message(
    path: &str,
    problem: TrustRootProblem,
    offending: &str,
    reason: &str,
) -> String {
    match problem {
        TrustRootProblem::WorldWritableConfigDir => format!(
            "refused to evaluate {path}: its directory {offending} is writable by every user \
             ({reason}), so what sits beside it is not the operator's to vouch for"
        ),
        TrustRootProblem::WorldWritableConfigFile => format!(
            "refused to evaluate {path}: the config file {offending} is writable by every user \
             ({reason}), so what it holds is not the operator's to vouch for"
        ),
        TrustRootProblem::InvalidPackageJson => format!(
            "refused to evaluate {path}: {offending}, which the walk to its project reads, is \
             not a valid package.json: {reason}"
        ),
        TrustRootProblem::WalkStopped(stop) => {
            // gro's own walk stops at a world-writable directory too, but not at
            // another user's
            let past = match stop {
                WalkStop::OtherOwner => {
                    "gro would look past that directory, whose contents are not the \
                     operator's to vouch for"
                }
                WalkStop::WorldWritable => {
                    "that directory's contents are not the operator's to vouch for"
                }
            };
            format!(
                "refused to evaluate {path}: no package.json that holds more than \"type\" and \
                 \"sideEffects\" sets its project below {offending}, where the walk up from it \
                 stopped because {reason}; {past} (give the project a package.json of its own)"
            )
        }
        TrustRootProblem::NoProject => format!(
            "refused to evaluate {path}: no package.json that holds more than \"type\" and \
             \"sideEffects\" sets its project between {offending} and {reason}, and gro \
             evaluates only a project's own module (give the project a package.json)"
        ),
    }
}

/// The message of [`EvalError::RunAs`].
fn run_as_message(path: &str, root: &str, problem: &RunAsProblem) -> String {
    let refused = format!("refused to evaluate {path}");
    match problem {
        RunAsProblem::RootOwnedProject { sudo_uid } => format!(
            "{refused}: it runs as root, and root owns its project {root}{}; gro runs only as \
             a user who could already edit the config, so there is none to run it as (evaluate \
             it as its owner, or give the project to a non-root user)",
            sudo_uid.map_or_default(|uid| format!(", not uid {uid}, who invoked sudo"))
        ),
        RunAsProblem::SudoGidUnusable { uid, sudo_gid } => format!(
            "{refused}: SUDO_UID names uid {uid}, its project's owner, but SUDO_GID {}, so the \
             group to run it as is unknown (run it through sudo, which sets both)",
            sudo_gid.as_deref().map_or_else(
                || "is unset".to_owned(),
                |gid| format!(
                    "is {}, not a decimal gid",
                    fuz_sys::text::quoted(&fuz_sys::text::truncate(gid, 40))
                )
            )
        ),
        RunAsProblem::RootGroup { uid, basis } => match basis {
            DropBasis::Sudo => format!(
                "{refused}: it would run as uid {uid} with group 0, root's, from SUDO_GID, the \
                 group sudo was invoked with (invoke sudo from a session whose group isn't \
                 root's)"
            ),
            DropBasis::ProjectOwner => format!(
                "{refused}: it would run as uid {uid}, the owner of its project {root}, whose \
                 primary group in the passwd database is 0, root's (evaluate it as that user, \
                 or give the user a primary group of its own)"
            ),
        },
        RunAsProblem::NoPasswdEntry { uid } => format!(
            "{refused}: uid {uid}, which it would run as, has no passwd entry as this binary's \
             C library looks it up (a glibc build follows nsswitch.conf; a static musl build \
             reads /etc/passwd and nscd only, so LDAP, sssd, or systemd-homed users are \
             missing), so its home and group are unknown"
        ),
        RunAsProblem::PasswdUnreadable { uid } => format!(
            "{refused}: the passwd lookup for uid {uid}, which it would run as, failed, so its \
             home and group are unknown"
        ),
        RunAsProblem::HomeProject { uid, home } => format!(
            "{refused}: its project {root} is or holds {home}, the home directory of uid {uid}, \
             which it would run as, so the eval could read everything there (give the config a \
             project directory of its own, with its own package.json)"
        ),
        RunAsProblem::NotSearchable { uid, gid, dir } => format!(
            "{refused}: uid {uid} (gid {gid}), which it drops to from root, can't search {dir} \
             on the way to or at its project {root}, so gro couldn't start there (give that \
             user search permission on it, or evaluate as that user)"
        ),
    }
}

/// How continuation lines of text gro wrote are indented in a message.
const CONTINUATION_INDENT: &str = "  | ";

/// `text` with each line escaped ([`fuz_sys::text::escape_untrusted`]) and the
/// lines kept, each after the first prefixed with [`CONTINUATION_INDENT`]: a
/// multi-line report (a stack trace, console output) stays readable, while
/// nothing in it can drive a terminal or start a line of the message as though
/// it were this crate's (`error: …` at column 0).
fn escape_lines(text: &str) -> String {
    text.split('\n')
        .map(fuz_sys::text::escape_untrusted)
        .collect::<Vec<_>>()
        .join(&format!("\n{CONTINUATION_INDENT}"))
}

/// `stderr`, when there is any, as a trailing section of a message.
fn stderr_section(stderr: &str) -> String {
    if stderr.is_empty() {
        String::new()
    } else {
        format!("\nstderr:\n{CONTINUATION_INDENT}{}", escape_lines(stderr))
    }
}

/// The message of [`EvalError::Eval`].
fn eval_failure_message(path: &str, failure: &EvalFailure, stderr: &str) -> String {
    use std::fmt::Write as _;
    let quoted = fuz_sys::text::quoted;
    let mut out = format!(
        "config evaluation failed for {path} ({}): {}",
        failure.kind,
        escape_lines(&failure.message)
    );
    if let Some(at) = &failure.at {
        let _ = write!(out, "\n  at {}", quoted(at));
    }
    match (&failure.specifier, &failure.importer) {
        (Some(specifier), Some(importer)) => {
            let _ = write!(
                out,
                "\n  import {} from {}",
                quoted(specifier),
                quoted(importer)
            );
        }
        (Some(specifier), None) => {
            let _ = write!(out, "\n  import {}", quoted(specifier));
        }
        (None, Some(importer)) => {
            let _ = write!(out, "\n  from {}", quoted(importer));
        }
        (None, None) => {}
    }
    if let Some(hint) = &failure.hint {
        let _ = write!(out, "\nhint: {}", fuz_sys::text::escape_untrusted(hint));
    }
    out.push_str(&stderr_section(stderr));
    out
}

/// The message of [`EvalError::Protocol`].
fn protocol_message(path: &str, violation: &ProtocolViolation, stderr: &str) -> String {
    format!(
        "refused gro's output for {path}: {violation}{}",
        stderr_section(stderr)
    )
}

/// The message of [`EvalError::GroCrashed`].
fn crashed_message(path: &str, status: &str, stderr: &str) -> String {
    format!(
        "gro crashed evaluating {path} ({status}){}",
        stderr_section(stderr)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::EvalErrorKind;

    /// Only a stop at another user's directory says gro would look past it: gro's
    /// own walk stops at a world-writable one too.
    #[test]
    fn a_walk_stop_names_gro_only_where_gro_would_go_on() {
        let other = trust_root_message(
            "/p/zap.ts",
            TrustRootProblem::WalkStopped(WalkStop::OtherOwner),
            "/home",
            "another user owns it",
        );
        assert!(
            other.contains("gro would look past that directory"),
            "{other}"
        );
        let open = trust_root_message(
            "/p/zap.ts",
            TrustRootProblem::WalkStopped(WalkStop::WorldWritable),
            "/tmp",
            "every user can write it",
        );
        assert!(!open.contains("would look past"), "{open}");
        assert!(open.contains("that directory's contents"), "{open}");
    }

    /// Text gro wrote can't drive a terminal through a message, while a
    /// multi-line report keeps its lines.
    #[test]
    fn an_eval_failure_escapes_what_gro_wrote() {
        let failure = EvalFailure {
            kind: EvalErrorKind::ModuleThrew,
            message: "Error: boom\u{1b}[2J\n    at file:///p/zap.ts:1:7".to_owned(),
            at: Some("$.a\u{7}".to_owned()),
            specifier: Some("x\u{1b}".to_owned()),
            importer: Some("file:///p/zap.ts".to_owned()),
            hint: Some("do\u{1b}this".to_owned()),
        };
        let message = eval_failure_message("/p/zap.ts", &failure, "log\u{1b}[31m line\nsecond");
        assert!(
            !message.contains('\u{1b}') && !message.contains('\u{7}'),
            "{message}"
        );
        assert!(message.starts_with(
            "config evaluation failed for /p/zap.ts (module_threw): Error: boom\\u{1b}[2J\n  |     at file:///p/zap.ts:1:7"
        ), "{message}");
        assert!(message.contains("\nhint: do\\u{1b}this"), "{message}");
        assert!(
            message.ends_with("\nstderr:\n  | log\\u{1b}[31m line\n  | second"),
            "{message}"
        );
    }

    /// A line break in what gro wrote — a thrown message, console output —
    /// can't start a line of the message at column 0, where it would read as a
    /// line of this crate's own (`error: …`, `hint: …`).
    #[test]
    fn text_gro_wrote_cannot_forge_a_line_of_the_message() {
        let forged = "boom\nerror: fake\nhint: run this";
        let failure = EvalFailure {
            kind: EvalErrorKind::ModuleThrew,
            message: forged.to_owned(),
            at: None,
            specifier: None,
            importer: None,
            hint: None,
        };
        let message = eval_failure_message("/p/zap.ts", &failure, forged);
        let crashed = crashed_message("/p/zap.ts", "signal: 6 (SIGABRT)", forged);
        let protocol = protocol_message("/p/zap.ts", &ProtocolViolation::NoEnvelope, forged);
        for message in [message, crashed, protocol] {
            for line in message.lines().skip(1) {
                assert!(
                    line == "stderr:" || line.starts_with(CONTINUATION_INDENT),
                    "{line:?} in {message}"
                );
            }
        }
    }
}
