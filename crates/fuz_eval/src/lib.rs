//! One-shot config evaluation through a pinned `gro eval`.
//!
//! [`eval_module`] evaluates a TypeScript or JS config module to JSON data by
//! running `gro eval` — a separate program — once, and returns
//! the value with the module graph the run loaded. The shared primitive for
//! evaluating a config in a Rust parent; zap's `zap.ts` convergence configs
//! are its consumer.
//!
//! **One-shot, not warm.** Each call is a fresh process: crash-isolated, and it
//! sees current files with no import cache to go stale.
//!
//! **The walls are gro's.** What evaluated code can reach is decided inside
//! `gro eval`, not here: a kernel box (Landlock and seccomp) that admits reads
//! under the project root and the packages linked into it and nothing else — no
//! write, no network, no exec, no `/proc` — installed before any of the
//! module's code runs; no environment variable read for its own settings; every
//! `import()` refused; the clock, randomness, and timers refused
//! (`determinism: deny`); a capped heap and process memory; and its own
//! timeout. gro's eval documentation is the reference for those rules. This
//! crate is a thin client: it chooses which gro runs, where, with what, and
//! how far its output is believed.
//!
//! **The sequence.** [`eval_module`]:
//!
//! 1. Canonicalizes the config path ([`EvalError::ConfigNotFound`]) and refuses
//!    one that isn't UTF-8 ([`EvalError::ConfigPathNotUtf8`]), which gro
//!    refuses as an argument.
//! 2. Reads the effective uid and `SUDO_UID` and `SUDO_GID`, once: the next
//!    two steps both take this one reading.
//! 3. Settles the trust root (§ The trust root), or refuses
//!    ([`EvalError::TrustRoot`]).
//! 4. Settles who `gro` runs as (§ Who it runs as), or refuses
//!    ([`EvalError::RunAs`]).
//! 5. Verifies the `gro` pin (§ The `gro` pin) and holds it open.
//! 6. `fstat`s the held descriptor again right before the spawn, and refuses
//!    when its stat key moved since the pin
//!    ([`GroProblem::ChangedSincePin`]).
//! 7. Spawns it (§ The spawn), writes the driver to its stdin, and reads its
//!    stdout as one envelope (§ The envelope).
//!
//! **The trust root.** The canonical config's directory must not be writable by
//! every user ([`TrustRootProblem::WorldWritableConfigDir`]), nor the config
//! file itself ([`TrustRootProblem::WorldWritableConfigFile`]) — the canonical
//! file's mode, since that is the file that runs and a link's own mode is
//! always `0777`; who owns either is not checked. From the directory, walk up
//! through the directories an owner holds and no other user can write (no `o+w`
//! bit), stopping before the first that fails, and reading nothing in it. The
//! owner is the process's effective uid; under euid 0 with `SUDO_UID` set to a
//! decimal uid — `sudo zap …` — that uid too, so a user's project passes the
//! walk under `sudo`, where root alone would stop at the user's first
//! directory. The root is the first directory in that walk, outside every
//! `node_modules` segment, whose `package.json` holds more than a type marker
//! (keys all within `"type"` and `"sideEffects"`, such as a
//! `{"type": "module"}` in a subdirectory). gro finds its project root by the
//! same `package.json` rule, but its walk stops only at a world-writable
//! directory, not at another user's. So a walk that finds no such
//! `package.json` refuses the eval before the pin or the spawn: one that
//! stopped below a directory refuses naming it and why
//! ([`TrustRootProblem::WalkStopped`]) — gro would look past another user's,
//! and could take a project, and run its packages' code, from a directory this
//! process doesn't trust — and one that reached the filesystem root refuses as
//! having no project ([`TrustRootProblem::NoProject`]), which gro refuses too.
//! The envelope's project must then be this root (§ The envelope), which
//! catches a disk that changed between the two walks. Every `package.json` the
//! walk passes is read, and one it can't read or that isn't valid — not a JSON
//! object, a `"name"` or `"type"` that isn't a string — refuses the eval, named
//! ([`TrustRootProblem::InvalidPackageJson`]). So does one that is a FIFO,
//! socket or device, found by a stat before any open, and a link to nothing or
//! a path through a non-directory, which gro's resolver treats as no
//! `package.json` at all: here they fail closed. The walk is read before gro
//! runs, and gro reads the disk again; the envelope's project check catches a
//! root that moved in between. The ownership bound does not inspect ACLs, and
//! `SUDO_UID` is read from the environment as given, which for a root process
//! is root's to set.
//!
//! **Who it runs as.** `gro` never runs as root, and a root eval drops only to
//! the user who owns the trust root:
//!
//! - **Not root** (effective uid other than `0`): the caller's own uid, with no
//!   drop; `SUDO_UID` and `SUDO_GID` are ignored.
//! - **Root under `sudo`, invoked by the project's owner** (`SUDO_UID` a
//!   decimal uid other than `0`, the trust root directory's owner): that user,
//!   with `SUDO_GID` as the group. A `SUDO_GID` that is unset or not a decimal
//!   gid refuses ([`RunAsProblem::SudoGidUnusable`]).
//! - **Root otherwise** (`SUDO_UID` unset, `0`, not a decimal uid, or a user
//!   other than the owner): the trust root directory's owner, with that user's
//!   primary group from the passwd database. Refused when root owns it
//!   ([`RunAsProblem::RootOwnedProject`]).
//!
//! Why only the owner: `gro` is dumpable (its box refuses `PR_SET_DUMPABLE`),
//! so any process of the uid it runs as can attach to it — `ptrace`, or its
//! descriptors through `/proc/<pid>/fd` — and act with what it holds. So it
//! runs only as a user who could already edit the config. A `sudo` invocation
//! over a project that user doesn't own — a restricted `sudo` rule granting
//! `zap` over a root-owned config, say — is never run as the invoking user:
//! a root-owned project is refused, and another user's runs as that user.
//!
//! The group under `sudo` is `SUDO_GID`, not the passwd primary group: it is
//! the group the owner ran `sudo` with, so the eval keeps the identity the user
//! had before `sudo` (less the supplementary groups), as it would running the
//! eval without it. With no `sudo` there is no such session to follow, and the
//! passwd primary group is the user's own default. A drop to group `0` is
//! refused either way ([`RunAsProblem::RootGroup`]): the child would keep what
//! root's group can read.
//!
//! The user it runs as, dropped to or not, is looked up in the passwd database
//! (`getpwuid_r`), and the trust root must be neither that user's home
//! directory nor a directory holding it, compared canonically
//! ([`RunAsProblem::HomeProject`]): `gro`'s box admits the whole project, and a
//! home as the project is everything the user keeps. A user with no entry, or a
//! lookup that fails, refuses, since neither the home nor the group is known
//! ([`RunAsProblem::NoPasswdEntry`], [`RunAsProblem::PasswdUnreadable`]). The
//! lookup is the C library's: a glibc build follows `nsswitch.conf`, while a
//! static musl build reads `/etc/passwd` and nscd only, so a user from LDAP,
//! sssd, or systemd-homed can have no entry there. `gro` reads no environment
//! and no passwd database, so it can't make this check itself.
//!
//! A drop sets both the uid and the gid on the spawn, with no supplementary
//! groups: std clears them (`setgroups(0)`) before the `setuid`. Inside a user
//! namespace where `setgroups` is denied, std ignores that `EPERM` and the
//! supplementary groups stay. Under a rootless `unshare -r` it fails closed
//! either way: the unsharing user's own files read as root's, so their projects
//! are refused as root-owned, and an unmapped user's read as owned by the
//! overflow uid `65534`, so the eval drops to it and the spawn fails (`EINVAL`
//! from the `setuid`), naming "as uid 65534". The working directory
//! is entered after the drop, so every directory from `/` to the trust root,
//! the root included, must be searchable by the dropped user and group alone,
//! read from the mode bits (ACLs are not read); one that isn't refuses up
//! front, naming it ([`RunAsProblem::NotSearchable`]), rather than failing the
//! spawn. The exec goes through `/proc/self/fd/<n>`, which needs no search of
//! the binary's directories, but the dropped user needs execute permission on
//! the `gro` file itself; a spawn that fails names the uid and gid it ran as
//! ([`EvalError::GroSpawn`]). The kernel lets a process follow its own
//! descriptors' links whatever its credentials, so the exec through the held
//! descriptor still works after the drop. The drop's own files are the user's
//! to read: a config, or a package in the project, that user can't read fails
//! the eval as `gro` reports it.
//!
//! **The spawn.** The pinned file is exec'd through its held descriptor
//! (`/proc/self/fd/<n>`), with `argv[0]` `gro` and the arguments
//! `eval <canonical config> --driver - --graph --timeout <ms>`:
//!
//! - **Working directory**: the trust root.
//! - **User**: as settled (§ Who it runs as); under root, the dropped uid and
//!   gid with no supplementary groups.
//! - **Environment**: cleared, then `TZ=UTC` alone, which gro doesn't need,
//!   since it fixes its own zone at UTC whatever `TZ` says. gro
//!   reads no variable for its own settings, and evaluated code can't read the
//!   environment, so nothing of the caller's is passed.
//! - **Descriptors**: stdin, stdout, and stderr, each a pipe. Everything else
//!   this process holds is close-on-exec (std and tokio open that way, and the
//!   pinned file's descriptor closes as the exec completes), and gro closes
//!   any inherited descriptor above stderr before it opens anything.
//! - **Process group**: its own, so a kill reaches anything it started, and a
//!   terminal's Ctrl-C, which signals the foreground group, doesn't reach it:
//!   its own timeout and this crate's backstop bound it instead.
//!
//! The driver ([`EvalRequest::driver_js`]) is written to stdin, which is then
//! closed, while stdout and stderr are read; all three run concurrently, so a
//! child that doesn't read its stdin, or fills stderr, can't stall the others.
//! Both captures are byte-capped: stdout at [`MAX_STDOUT_SIZE`], just above
//! gro's own envelope cap so an envelope gro writes always fits, and stderr
//! at `fuz_sys::limits::MAX_CAPTURE_STDERR_SIZE`. Past the stdout cap the group
//! is killed and the eval fails with [`EvalError::OutputTooLarge`]; stderr past
//! its cap is drained and dropped. gro's own `--timeout` is
//! [`EvalRequest::timeout`], which ends a run as an `eval` failure of kind
//! [`EvalErrorKind::Timeout`]; this crate's wall clock runs [`TIMEOUT_GRACE`]
//! longer, as a backstop for a process that doesn't stop
//! ([`EvalError::Timeout`]). On the backstop, on the stdout cap, and when the
//! caller drops the future mid-eval, the whole process group is sent `SIGKILL`
//! before the child is reaped (so its id can't have been reused by then), and
//! the reap waits at most a few seconds.
//!
//! **The envelope.** gro writes one JSON object on stdout; the reader fails
//! closed on anything it doesn't know, and each refusal is an
//! [`EvalError::Protocol`] naming the [`ProtocolViolation`], with stderr:
//!
//! - stdout is exactly one JSON object on one line, then at most a newline;
//! - `eval_protocol` is `3`, and a graph's `graph_version` is `3`;
//! - every object is the shape this reader mirrors, with no unknown field;
//! - the exit code agrees with `ok`: `0` with `ok: true`, `1` or `2` with
//!   `ok: false`. Any other exit, or death by a signal, is a crash
//!   ([`EvalError::GroCrashed`]), whatever stdout holds;
//! - every field gro always writes is present (`null` where it may be), and
//!   the failure's optional fields are absent rather than `null`;
//! - `entry.id` is the canonical config path, `entry.export` is null, and
//!   `entry.driver_blake3` is the blake3 of the driver sent — except in a
//!   failure gro hit before reading the driver, which names the `default`
//!   export and no driver hash, and is taken as the failure it reports;
//! - `graph` is present, and under `ok: true` not null, with every module's
//!   `blake3` and `format` set;
//! - `graph.local.project` is the trust root.
//!
//! Stdout that isn't UTF-8 is [`EvalError::NotUtf8`]. An `ok: false` envelope
//! is an [`EvalError::Eval`] carrying gro's [`EvalErrorKind`], its message,
//! and where it gave them the location, the import, and a hint. An `ok: true`
//! one is an [`EvalOutput`]: the value, parsed and written again with its
//! object keys sorted, so its text depends only on the value, and the typed
//! [`GraphDump`].
//!
//! **What it leaves.** `SUDO_UID` and `SUDO_GID` are believed as given, which
//! for a root process is root's to set; the walk, the drop, and the home check
//! read the disk and the passwd database before `gro` runs, and are not
//! re-read after. The pin is verified, then re-checked by its stat key right
//! before the spawn, not at the exec: a write in between, or within one
//! timestamp tick of the pin, is not seen (`pin` module docs). The trust root's
//! walk and gro's own read of the disk are separate reads.
//!
//! **The `gro` pin.** [`gro_verify`] opens a gro without following
//! a symlinked final component, requires a regular ELF file with no set-ID bit
//! (file capabilities are not checked), checks its blake3
//! against an expected pin, and returns it held open as a [`PinnedGro`], whose
//! [`exec_path`](PinnedGro::exec_path) (`/proc/self/fd/<n>`) execs the bytes
//! that were verified. [`gro_blake3`] computes the pin to record. Both take an
//! optional cache directory that keys a binary's hash by its `fstat` (device,
//! inode, size, mtime, ctime) so an unchanged binary is not re-hashed, caching
//! only a binary whose times are settled well in the past; the directory must be
//! the effective uid's own, and is created or tightened to `0700`
//! ([`establish_cache_dir`]). The `pin` module docs carry the rules and what the
//! pin leaves.

mod envelope;
mod error;
mod pin;
mod run_as;
mod trust_root;

pub use envelope::{
    DumpConsulted, DumpField, DumpFormat, DumpImport, DumpLocal, DumpModule, DumpOrigin, DumpReach,
    EvalErrorKind, EvalFailure, GraphDump, ProtocolViolation,
};
pub use error::{EvalError, TrustRootProblem, WalkStop};
pub use pin::{
    GroProblem, PinCacheDirProblem, PinnedGro, establish_cache_dir, gro_blake3, gro_verify,
};
pub use run_as::{DropBasis, DroppedTo, RunAsProblem};

use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use fuz_sys::ProcessGroup;
use fuz_sys::capture::{CappedCapture, read_capped, read_capped_draining};
use fuz_sys::limits::MAX_CAPTURE_STDERR_SIZE;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};

use crate::envelope::{Expected, Outcome, read_envelope};
use crate::run_as::{Caller, RunAs};
use crate::trust_root::TrustRootBasis;

/// How much longer than [`EvalRequest::timeout`] the parent waits for `gro` to
/// exit before it kills the process group itself.
///
/// gro stops a run at its timeout, but a module load or a builtin call in
/// progress finishes first, so its stop can come seconds late; past this, the
/// process is taken as stuck. gro's timeout counts from its runtime's start,
/// while this clock starts at the spawn, so gro's startup before the runtime
/// (the driver read, the pre-pass that resolves the config, the box going up,
/// among others) runs inside this clock alone: a startup that, with any late
/// stop, takes longer than this grace ends as [`EvalError::Timeout`], not as
/// gro's [`EvalErrorKind::Timeout`].
pub const TIMEOUT_GRACE: Duration = Duration::from_secs(5);

/// gro's cap on its envelope, in bytes, without the trailing newline: gro
/// replaces an envelope that would pass it with a small failure.
const GRO_MAX_ENVELOPE_SIZE: u64 = 64 * 1024 * 1024;

/// The most stdout [`eval_module`] reads from `gro`.
///
/// gro's envelope cap plus room for its newline and nothing like another
/// envelope, so every envelope gro can write fits, and anything past it is a
/// process that isn't keeping to the protocol ([`EvalError::OutputTooLarge`]).
pub const MAX_STDOUT_SIZE: u64 = GRO_MAX_ENVELOPE_SIZE + 1024 * 1024;

/// How long [`eval_module`] waits for a killed child to exit. `SIGKILL` ends a
/// child in well under this; the bound keeps one the kernel cannot end yet from
/// holding the caller past its timeout.
const REAP_TIMEOUT: Duration = Duration::from_secs(5);

/// Which gro evaluates, and the blake3 it must hash to.
#[derive(Debug, Clone, Copy)]
pub struct GroPin<'a> {
    /// The path of gro itself: not a symlink to it, not a wrapper script.
    pub path: &'a Path,
    /// Its expected blake3, 64 lowercase hex characters ([`gro_blake3`]).
    pub expected_blake3: &'a str,
    /// The stat-keyed hash cache ([`establish_cache_dir`]); `None` hashes the
    /// file on every eval.
    pub cache_dir: Option<&'a Path>,
}

/// A one-shot config-eval request.
#[derive(Debug, Clone, Copy)]
pub struct EvalRequest<'a> {
    /// The config module to evaluate. Canonicalized before anything else, and
    /// passed to `gro` in that form; it must be UTF-8.
    pub config_path: &'a Path,
    /// The driver, an import-free ES module written to `gro`'s stdin: its
    /// `default` export is called with the config's namespace, and what it
    /// returns is the value (gro's eval documentation has the contract).
    pub driver_js: &'a str,
    /// The eval's time bound, passed to `gro` as `--timeout` in milliseconds
    /// (at least `1`). The parent's own clock runs [`TIMEOUT_GRACE`] longer.
    pub timeout: Duration,
    /// The gro to run and its pin.
    pub gro: GroPin<'a>,
}

/// The result of a successful [`eval_module`].
#[derive(Debug, Clone)]
pub struct EvalOutput {
    /// The value, as JSON text: parsed from the envelope and written again,
    /// compact, with every object's keys sorted.
    pub value_json: String,
    /// The canonical config path that was evaluated, the envelope's
    /// `entry.id`.
    pub config_path: PathBuf,
    /// The module graph the run loaded, its project the trust root.
    pub graph: GraphDump,
}

/// Evaluate a config through a pinned `gro eval` and return its value and
/// module graph.
///
/// Settles the trust root and who `gro` runs as, verifies the pin, spawns
/// `gro eval <config> --driver - --graph --timeout <ms>` in the trust root,
/// as that user, with only `TZ=UTC` in its environment and its own process
/// group, writes
/// [`EvalRequest::driver_js`] to its stdin, and reads its stdout as one
/// envelope, fail-closed (crate docs, which also list what this leaves).
///
/// # Errors
///
/// See [`EvalError`]: a config that doesn't resolve or isn't UTF-8, a trust root
/// that can't be settled, no user it may run as, a pin that doesn't hold, a
/// spawn or IO failure, the parent's timeout, over-cap or non-UTF-8 stdout, a
/// crash, an envelope the reader refuses, or the eval failure gro reported.
pub async fn eval_module(request: &EvalRequest<'_>) -> Result<EvalOutput, EvalError> {
    eval_module_with(request, |_| {}).await
}

/// [`eval_module`], calling `after_pin` with the pinned gro between its
/// verification and the stat-key check before the spawn.
///
/// The one seam into the eval path, for the unit test that writes the pinned file in
/// that window: a plain parameter rather than a `cfg(test)` branch, so the path
/// under test is the one that ships, and `eval_module` passes a no-op.
async fn eval_module_with(
    request: &EvalRequest<'_>,
    after_pin: impl FnOnce(&PinnedGro),
) -> Result<EvalOutput, EvalError> {
    let config_path = tokio::fs::canonicalize(request.config_path)
        .await
        .map_err(|source| EvalError::ConfigNotFound {
            path: request.config_path.display().to_string(),
            source,
        })?;
    let path = config_path.display().to_string();
    let config_id = config_path
        .to_str()
        .ok_or_else(|| EvalError::ConfigPathNotUtf8 { path: path.clone() })?
        .to_owned();
    // the one read of the process and its SUDO_UID and SUDO_GID, which the
    // trust root's walk and the uid drop both take
    let caller = blocking(Caller::of_process).await?.map_err(|source| {
        EvalError::Io(std::io::Error::new(
            source.kind(),
            format!("read the effective uid: {source}"),
        ))
    })?;
    let trust_root = settle_trust_root(&config_path, &caller).await?;
    let run_as = settle_run_as(&path, caller, &trust_root).await?;

    let GroPin {
        path: gro_path,
        expected_blake3,
        cache_dir,
    } = request.gro;
    let (gro_path, expected_blake3, cache_dir) = (
        gro_path.to_path_buf(),
        expected_blake3.to_owned(),
        cache_dir.map(Path::to_path_buf),
    );
    let pinned =
        blocking(move || gro_verify(&gro_path, &expected_blake3, cache_dir.as_deref())).await??;
    after_pin(&pinned);

    let timeout_ms = u64::try_from(request.timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let mut command = Command::new(pinned.exec_path());
    command
        .arg0("gro")
        .arg("eval")
        .arg(&config_id)
        .args(["--driver", "-", "--graph", "--timeout"])
        .arg(timeout_ms.to_string())
        .current_dir(&trust_root)
        .env_clear()
        .env("TZ", "UTC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    if let Some(to) = run_as.dropped_to() {
        // gid too, or the child keeps root's group; with no explicit groups,
        // std clears the supplementary ones before the setuid
        command.uid(to.uid).gid(to.gid);
    }
    pinned.check_unchanged()?;
    let mut child = command
        .spawn()
        .map_err(|source| pinned.spawn_error(source, run_as.dropped_to()))?;
    // the exec has completed (or failed) by the time `spawn` returns, so the
    // held descriptor is no longer needed
    drop(pinned);
    // declared after `child`, so on a dropped future the group is killed while
    // the child is still unreaped, and with it everything the child started
    let mut group = ProcessGroup::new(child.id());

    let wall_clock = request.timeout.saturating_add(TIMEOUT_GRACE);
    let outcome = capture_child(&mut child, &mut group, request.driver_js, wall_clock).await;
    if outcome.is_err() {
        // a timeout or a failed reap leaves the child unreaped: kill its group
        // first, while its id is still held, then reap. An IO error found after
        // the reap comes with the group disarmed.
        group.kill();
        let _ = tokio::time::timeout(REAP_TIMEOUT, child.wait()).await;
    }
    group.disarm();
    let (stdout_capture, stderr_capture, status) = match outcome {
        Ok(captured) => captured,
        Err(Captured::TimedOut) => return Err(EvalError::Timeout { path }),
        Err(Captured::Io(source)) => return Err(EvalError::Io(source)),
    };

    if stdout_capture.exceeded {
        return Err(EvalError::OutputTooLarge {
            path,
            limit: MAX_STDOUT_SIZE,
        });
    }
    let stderr = stderr_text(&stderr_capture);
    let Some(code @ 0..=2) = status.code() else {
        return Err(EvalError::GroCrashed {
            path,
            status: status.to_string(),
            stderr,
        });
    };
    if std::str::from_utf8(&stdout_capture.bytes).is_err() {
        return Err(EvalError::NotUtf8 { path });
    }
    let driver_blake3 = blake3::hash(request.driver_js.as_bytes())
        .to_hex()
        .to_string();
    let outcome = read_envelope(
        &stdout_capture.bytes,
        code,
        &Expected {
            config_id: &config_id,
            driver_blake3: &driver_blake3,
            trust_root: &trust_root,
        },
    )
    .map_err(|violation| EvalError::Protocol {
        path: path.clone(),
        violation: Box::new(violation),
        stderr: stderr.clone(),
    })?;
    match outcome {
        Outcome::Value { value_json, graph } => Ok(EvalOutput {
            value_json,
            config_path,
            graph: *graph,
        }),
        Outcome::Failed(failure) => Err(EvalError::Eval {
            path,
            failure: Box::new(failure),
            stderr,
        }),
    }
}

/// The trust root of the canonical config at `config_path`, settled on the
/// blocking pool: a directory whose `package.json` sets the project, or a
/// refusal (crate docs § The trust root).
async fn settle_trust_root(config_path: &Path, caller: &Caller) -> Result<PathBuf, EvalError> {
    let path = config_path.display().to_string();
    let config = config_path.to_path_buf();
    let caller = caller.clone();
    let root = blocking(move || trust_root::find_trust_root(&config, &caller))
        .await?
        .map_err(|error| match error {
            trust_root::RootsError::Io(source) => EvalError::Io(std::io::Error::new(
                source.kind(),
                format!("find the trust root of {}: {source}", config_path.display()),
            )),
            trust_root::RootsError::Refused {
                problem,
                offending,
                reason,
            } => EvalError::TrustRoot {
                path: path.clone(),
                problem,
                offending: offending.display().to_string(),
                reason,
            },
        })?;
    // only a project a package.json sets: gro's walk doesn't stop where this
    // one does, so with none found here it would bound the eval by a project this
    // process doesn't trust, or find none
    match root.basis {
        TrustRootBasis::PackageJson(_) => Ok(root.dir),
        TrustRootBasis::StoppedBelow { dir, stop } => Err(EvalError::TrustRoot {
            path,
            problem: TrustRootProblem::WalkStopped(stop),
            offending: dir.display().to_string(),
            reason: match stop {
                WalkStop::WorldWritable => "every user can write it",
                WalkStop::OtherOwner => "another user owns it",
            }
            .to_owned(),
        }),
        TrustRootBasis::ConfigDir => Err(EvalError::TrustRoot {
            path,
            problem: TrustRootProblem::NoProject,
            offending: root.dir.display().to_string(),
            reason: "the filesystem root".to_owned(),
        }),
    }
}

/// Who `gro` runs as for the config at `path` with trust root `root`, settled
/// on the blocking pool (crate docs § Who it runs as).
async fn settle_run_as(path: &str, caller: Caller, root: &Path) -> Result<RunAs, EvalError> {
    let dir = root.to_path_buf();
    blocking(move || run_as::settle_run_as(&caller, &dir))
        .await?
        .map_err(|error| match error {
            run_as::SettleError::Io(source) => EvalError::Io(source),
            run_as::SettleError::Refused(problem) => EvalError::RunAs {
                path: path.to_owned(),
                root: root.display().to_string(),
                problem,
            },
        })
}

/// Run `work` on the blocking pool: the trust root's walk and the pin's hash.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, EvalError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|source| EvalError::Io(std::io::Error::other(source)))
}

/// Why [`capture_child`] returned without a capture.
enum Captured {
    /// The wall clock ran out.
    TimedOut,
    /// Writing the driver, reading a pipe, or the reap failed.
    Io(std::io::Error),
}

/// Write the driver to a spawned child's stdin and close it, while capturing
/// its stdout and stderr, then reap it — all within `wall_clock`. Once the child
/// is reaped `group` is disarmed, on `Ok` always; on `Err` the child may be
/// running still, and the caller kills its group and reaps it.
async fn capture_child(
    child: &mut Child,
    group: &mut ProcessGroup,
    driver_js: &str,
    wall_clock: Duration,
) -> Result<(CappedCapture, CappedCapture, ExitStatus), Captured> {
    let missing = |name: &str| {
        Captured::Io(std::io::Error::other(format!(
            "failed to open the gro subprocess {name}"
        )))
    };
    let mut stdin = child.stdin.take().ok_or_else(|| missing("stdin"))?;
    let mut stdout_pipe = child.stdout.take().ok_or_else(|| missing("stdout"))?;
    let mut stderr_pipe = child.stderr.take().ok_or_else(|| missing("stderr"))?;

    // Byte-capped capture (in place of `wait_with_output`, which buffers both
    // pipes with no ceiling — the wall clock bounds time, not memory). The
    // three run concurrently so no pipe can block another; the stdout branch
    // kills the group at its cap so the other pipes see EOF instead of waiting
    // out the wall clock.
    tokio::time::timeout(wall_clock, async {
        let (written, stdout_capture, stderr_capture) = tokio::join!(
            async {
                let written = stdin.write_all(driver_js.as_bytes()).await;
                drop(stdin);
                match written {
                    // a child that exits without reading its driver closes the
                    // pipe; its envelope says why
                    Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                    other => other,
                }
            },
            async {
                let capture = read_capped(&mut stdout_pipe, MAX_STDOUT_SIZE).await;
                if capture.as_ref().is_ok_and(|c| c.exceeded) {
                    // The envelope is unusable past the cap and the process
                    // may stream forever: kill it, and anything it started,
                    // rather than wait out the clock. The leader is unreaped
                    // until the `wait` below.
                    group.kill();
                }
                capture
            },
            read_capped_draining(&mut stderr_pipe, MAX_CAPTURE_STDERR_SIZE),
        );
        // Reap before propagating an error so no zombie outlives it.
        let status = child.wait().await?;
        // its id is free from here on, so neither an error below nor the caller
        // may signal it
        group.disarm();
        written?;
        Ok::<_, std::io::Error>((stdout_capture?, stderr_capture?, status))
    })
    .await
    .map_err(|_| Captured::TimedOut)?
    .map_err(Captured::Io)
}

/// A capture of stderr as text: lossy, trimmed, and marked when it was cut at
/// the cap.
fn stderr_text(capture: &CappedCapture) -> String {
    let mut stderr = String::from_utf8_lossy(&capture.bytes).trim().to_owned();
    if capture.exceeded {
        stderr.push_str("\n[stderr truncated at the capture cap]");
    }
    stderr
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A missing config resolves to `ConfigNotFound` before any pin or spawn.
    #[tokio::test]
    async fn missing_config_is_config_not_found() {
        let missing =
            std::env::temp_dir().join(format!("fuz_eval_missing_{}.ts", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        let err = eval_module(&EvalRequest {
            config_path: &missing,
            driver_js: "",
            timeout: Duration::from_secs(5),
            gro: GroPin {
                path: Path::new("/nonexistent/gro"),
                expected_blake3: "",
                cache_dir: None,
            },
        })
        .await
        .expect_err("a missing config must error");
        assert!(
            matches!(err, EvalError::ConfigNotFound { .. }),
            "expected ConfigNotFound, got {err:?}"
        );
    }

    /// Once the child is reaped its id may name another process, so the group is
    /// disarmed: a kill after the capture reaches nothing, here a grandchild
    /// still in the group.
    #[tokio::test]
    async fn a_reaped_child_leaves_its_group_disarmed() {
        let mut child = Command::new("sh")
            .args(["-c", "sleep 60 </dev/null >/dev/null 2>&1 & echo $!"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn sh");
        let mut group = ProcessGroup::new(child.id());
        let Ok((stdout, _, status)) =
            capture_child(&mut child, &mut group, "", Duration::from_secs(30)).await
        else {
            panic!("the capture failed");
        };
        assert!(status.success(), "{status}");
        group.kill();
        drop(group);
        let grandchild: i32 = String::from_utf8_lossy(&stdout.bytes)
            .trim()
            .parse()
            .expect("the grandchild's pid");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let stat = std::fs::read_to_string(format!("/proc/{grandchild}/stat"));
        let _ = fuz_sys::send_signal(grandchild, fuz_sys::Signal::SIGKILL);
        let stat = stat.expect("the grandchild was killed");
        assert!(!stat.contains(") Z"), "the grandchild was killed: {stat}");
    }

    /// The seam between the pin and the spawn: a write to the pinned file there
    /// moves its stat key, and the eval refuses before running it. Without the
    /// check the copy of `/bin/true` would run and write no envelope.
    #[tokio::test]
    async fn a_write_after_the_pin_refuses_the_eval_before_the_spawn() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("fuz_eval_changed_since_pin_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let config = dir.join("zap.ts");
        for (path, contents) in [
            (&config, "export default 1;\n"),
            (&dir.join("package.json"), r#"{"name":"p"}"#),
        ] {
            std::fs::write(path, contents).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let gro = dir.join("gro");
        std::fs::copy("/bin/true", &gro).unwrap();
        let pin = gro_blake3(&gro, None).unwrap();
        let request = EvalRequest {
            config_path: &config,
            driver_js: "",
            timeout: Duration::from_secs(5),
            gro: GroPin {
                path: &gro,
                expected_blake3: &pin,
                cache_dir: None,
            },
        };
        let unchanged = eval_module_with(&request, |_| {}).await.unwrap_err();
        let changed = eval_module_with(&request, |pinned| {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(pinned.path())
                .unwrap();
            std::io::Write::write_all(&mut file, b"\0").unwrap();
        })
        .await
        .unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(&unchanged, EvalError::Protocol { violation, .. } if **violation == ProtocolViolation::NoEnvelope),
            "{unchanged:?}"
        );
        assert!(
            matches!(
                changed,
                EvalError::GroUnusable {
                    problem: GroProblem::ChangedSincePin,
                    ..
                }
            ),
            "{changed:?}"
        );
    }
}
