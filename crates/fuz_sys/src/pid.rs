//! PID utilities: liveness, signals, and the process group a child leads

use nix::errno::Errno;
use nix::sys::signal::{kill, killpg};
use nix::unistd::Pid;

/// The typed signal callers pass to [`send_signal`] (re-exported from `nix`
/// so consumers name `Signal::SIGTERM` without depending on `nix` directly).
pub use nix::sys::signal::Signal;

/// Check if a process with the given PID is alive
///
/// On Linux, uses `/proc/{pid}` existence check (fast).
/// On other Unix, falls back to a null-signal (`kill(pid, 0)`) probe.
#[cfg(target_os = "linux")]
#[must_use]
pub fn is_pid_alive(pid: i32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(all(unix, not(target_os = "linux")))]
#[must_use]
pub fn is_pid_alive(pid: i32) -> bool {
    // `kill(pid, None)` sends the null signal — a pure existence/permission
    // probe. Only `ESRCH` means "no such process"; `EPERM` means it exists but
    // we may not signal it, so treat that (and any other errno) as alive,
    // matching the Linux `/proc` branch's existence semantics.
    !matches!(kill(Pid::from_raw(pid), None), Err(Errno::ESRCH))
}

/// Send a signal to a process via `kill(2)` directly (no `kill(1)` subprocess).
///
/// Returns `Ok(true)` if the signal was delivered, `Ok(false)` if the process
/// no longer exists (`ESRCH` — not an error, so callers stay idempotent), and
/// `Err` for any other failure (e.g. `EPERM`).
///
/// # Errors
///
/// Returns the underlying `nix::errno::Errno` for any failure other than
/// `ESRCH`.
pub fn send_signal(pid: i32, signal: Signal) -> nix::Result<bool> {
    match kill(Pid::from_raw(pid), signal) {
        Ok(()) => Ok(true),
        Err(Errno::ESRCH) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The process group a child leads, killed on [`Self::kill`] and, while armed,
/// on drop: the child, and whatever it started that stayed in the group.
///
/// Signal it only while the leader is unreaped, so its id can't have been
/// reused: declare it after the child, so it drops first, and
/// [`Self::disarm`] it once the child is reaped.
#[derive(Debug)]
#[must_use = "dropping an armed group kills it"]
pub struct ProcessGroup(Option<Pid>);

impl ProcessGroup {
    /// The group led by the child `leader_pid` names (`Child::id`), spawned with
    /// `process_group(0)`. An id of `1` or less names no group.
    pub fn new(leader_pid: Option<u32>) -> Self {
        Self(
            leader_pid
                .and_then(|id| i32::try_from(id).ok())
                // `killpg(2)` reads `0` as the caller's own group, and `1` is
                // `kill(-1)`: every process it may signal.
                .filter(|&id| id > 1)
                .map(Pid::from_raw),
        )
    }

    /// `SIGKILL` the group, best effort: one already gone is not an error.
    pub fn kill(&self) {
        if let Some(pgid) = self.0 {
            let _ = killpg(pgid, Signal::SIGKILL);
        }
    }

    /// Stop killing the group, on drop and on [`Self::kill`]: the leader is
    /// reaped, or the group is already killed.
    pub const fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::cast_possible_wrap,
        reason = "the current PID fits i32 on every supported platform, and the cast reads cleaner than `i32::try_from(...).unwrap()` in these assertions"
    )]
    use super::*;

    #[test]
    fn test_is_pid_alive_current_process() {
        // Current process is definitely alive
        let pid = std::process::id() as i32;
        assert!(is_pid_alive(pid));
    }

    #[test]
    fn test_is_pid_alive_nonexistent() {
        // PID 1 is init, but very high PIDs are unlikely to exist
        // Use a PID that's almost certainly not in use
        assert!(!is_pid_alive(i32::MAX));
    }

    #[test]
    fn test_send_signal_nonexistent() {
        // Signalling a nonexistent PID surfaces as `Ok(false)` (ESRCH mapped to
        // "process gone"), never `Err` — so callers stay idempotent.
        let result = send_signal(i32::MAX, Signal::SIGTERM);
        assert!(result.is_ok());
        assert!(!result.unwrap(), "nonexistent pid → Ok(false)");
    }

    #[test]
    fn a_process_group_needs_an_id_past_one() {
        for id in [
            None,
            Some(0),
            Some(1),
            Some(i32::MAX.unsigned_abs() + 1),
            Some(u32::MAX),
        ] {
            assert_eq!(ProcessGroup::new(id).0, None, "{id:?}");
        }
        let mut group = ProcessGroup::new(Some(i32::MAX.unsigned_abs()));
        assert_eq!(group.0, Some(Pid::from_raw(i32::MAX)));
        group.disarm();
        assert_eq!(group.0, None);
    }

    /// Dropping an armed group kills its leader; a disarmed one is left alone.
    #[test]
    fn a_process_group_is_killed_on_drop_while_armed() {
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

        let sleeper = || {
            std::process::Command::new("sleep")
                .arg("60")
                .process_group(0)
                .spawn()
                .expect("spawn sleep")
        };
        let mut child = sleeper();
        drop(ProcessGroup::new(Some(child.id())));
        let status = child.wait().expect("reap");
        assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));

        let mut child = sleeper();
        let mut group = ProcessGroup::new(Some(child.id()));
        group.disarm();
        group.kill();
        drop(group);
        // the first signal to reach it is this one
        assert_eq!(send_signal(child.id() as i32, Signal::SIGTERM), Ok(true));
        let status = child.wait().expect("reap");
        assert_eq!(status.signal(), Some(Signal::SIGTERM as i32));
    }
}
