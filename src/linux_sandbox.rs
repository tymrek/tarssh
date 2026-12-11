//! Linux sandboxing, applied once the listeners are open and privileges dropped:
//!
//! * Landlock: no filesystem access at all (nothing may be opened, created,
//!   executed or truncated), no TCP bind/connect, no abstract-socket or
//!   signal scope outside the process. Best effort: older kernels apply what
//!   they support and the enforcement status is returned so the caller logs
//!   it (at `info` when `FullyEnforced`, `warn` otherwise).
//! * seccomp-bpf: an allowlist of the syscalls a current-thread Tokio runtime
//!   needs to accept connections, write to them and keep time, applied across
//!   all threads via `SECCOMP_FILTER_FLAG_TSYNC`. Anything else kills the
//!   process (`strict`) or is only logged by the kernel (`log`, for finding a
//!   missing syscall on a new libc or kernel).
//!
//! tarssh never reads from a client socket, never opens files after start-up
//! and never makes outbound connections, so the allowlist is short.

use std::collections::BTreeMap;
use std::convert::TryInto;
use std::fmt;

use landlock::{
    Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus,
    Scope, ABI,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Mode {
    /// Landlock plus seccomp; a syscall outside the allowlist kills the process
    Strict,
    /// Landlock plus seccomp in log mode (the kernel logs, nothing is blocked)
    Log,
    /// No Linux sandbox
    Off,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mode::Strict => f.write_str("strict"),
            Mode::Log => f.write_str("log"),
            Mode::Off => f.write_str("off"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockStatus {
    Off,
    FullyEnforced,
    PartiallyEnforced,
    NotEnforced,
}

impl fmt::Display for LandlockStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LandlockStatus::Off => f.write_str("off"),
            LandlockStatus::FullyEnforced => f.write_str("FullyEnforced"),
            LandlockStatus::PartiallyEnforced => f.write_str("PartiallyEnforced"),
            LandlockStatus::NotEnforced => f.write_str("NotEnforced"),
        }
    }
}

impl From<RulesetStatus> for LandlockStatus {
    fn from(status: RulesetStatus) -> Self {
        match status {
            RulesetStatus::FullyEnforced => LandlockStatus::FullyEnforced,
            RulesetStatus::PartiallyEnforced => LandlockStatus::PartiallyEnforced,
            RulesetStatus::NotEnforced => LandlockStatus::NotEnforced,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub mode: Mode,
    pub landlock: LandlockStatus,
    pub seccomp: &'static str,
}

impl Status {
    /// Returns true when the requested sandbox is fully enforced (or disabled).
    pub fn is_fully_enforced(&self) -> bool {
        self.mode == Mode::Off || self.landlock == LandlockStatus::FullyEnforced
    }

    pub fn format_text(&self) -> String {
        if self.mode == Mode::Off {
            "sandbox, off".into()
        } else {
            format!(
                "sandbox, mode: {}, landlock: {}, seccomp: {}",
                self.mode, self.landlock, self.seccomp
            )
        }
    }

    pub fn format_kv(&self) -> String {
        format!(
            "SANDBOX mode={} landlock={} seccomp={}",
            self.mode, self.landlock, self.seccomp
        )
    }
}

/// Syscalls tarssh needs after start-up, as numbers for the architecture
/// being compiled for. Found by tracing a full run (connect, banner writes,
/// client disconnect, write timeout, SIGUSR1/SIGHUP/SIGTERM, exit).
fn allowed() -> Vec<i64> {
    let mut v = vec![
        // the work: accept, peer address, write the banner, close
        libc::SYS_accept4,
        libc::SYS_getpeername,
        libc::SYS_getsockname,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_sendto,
        libc::SYS_sendmsg,
        libc::SYS_shutdown,
        libc::SYS_close,
        libc::SYS_fcntl,
        libc::SYS_ioctl,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_read,     // eventfd wakeups
        libc::SYS_recvfrom, // Tokio signal driver socketpair
        libc::SYS_recvmsg,
        // the runtime: epoll, wakeups, futexes, signals, time
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_futex,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigaction,
        libc::SYS_sigaltstack,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_restart_syscall,
        libc::SYS_sched_yield,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        // memory
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_mprotect,
        libc::SYS_brk,
        // leaving
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    #[cfg(target_arch = "x86_64")]
    v.extend([libc::SYS_epoll_wait, libc::SYS_accept]);
    v.push(libc::SYS_epoll_pwait2);
    v
}

fn seccomp(mode: Mode) -> Result<(), String> {
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e| format!("seccomp: unsupported architecture: {:?}", e))?;
    let rules: BTreeMap<i64, Vec<SeccompRule>> =
        allowed().into_iter().map(|n| (n, Vec::new())).collect();
    let mismatch = match mode {
        Mode::Log => SeccompAction::Log,
        _ => SeccompAction::KillProcess,
    };
    let filter = SeccompFilter::new(rules, mismatch, SeccompAction::Allow, arch)
        .map_err(|e| format!("seccomp: {}", e))?;
    let prog: BpfProgram = filter.try_into().map_err(|e| format!("seccomp: {}", e))?;
    // seccomp without CAP_SYS_ADMIN needs no_new_privs; Landlock sets it too.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!(
            "prctl(NO_NEW_PRIVS): {}",
            std::io::Error::last_os_error()
        ));
    }
    // Apply across all threads via SECCOMP_FILTER_FLAG_TSYNC for defense-in-depth.
    seccompiler::apply_filter_all_threads(&prog).map_err(|e| format!("seccomp: {}", e))
}

fn landlock() -> Result<LandlockStatus, String> {
    let abi = ABI::V6;
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
        .and_then(|r| r.scope(Scope::from_all(abi)))
        .and_then(|r| r.create())
        .and_then(|r| r.restrict_self())
        .map_err(|e| format!("landlock: {}", e))?;
    Ok(status.ruleset.into())
}

/// Apply the sandbox. Returns the enforcement status for logging, or an error
/// (the caller exits: a requested sandbox that can't be applied is fatal).
pub fn apply(mode: Mode) -> Result<Status, String> {
    if mode == Mode::Off {
        return Ok(Status {
            mode,
            landlock: LandlockStatus::Off,
            seccomp: "off",
        });
    }
    let ll = landlock()?;
    seccomp(mode)?;
    Ok(Status {
        mode,
        landlock: ll,
        seccomp: if mode == Mode::Log { "log" } else { "kill" },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_compiles_for_this_arch() {
        let arch = std::env::consts::ARCH.try_into().unwrap();
        let rules: BTreeMap<i64, Vec<SeccompRule>> =
            allowed().into_iter().map(|n| (n, Vec::new())).collect();
        let f = SeccompFilter::new(
            rules,
            SeccompAction::KillProcess,
            SeccompAction::Allow,
            arch,
        )
        .unwrap();
        let _p: BpfProgram = f.try_into().unwrap();
    }

    #[test]
    fn no_duplicate_syscalls() {
        let mut v = allowed();
        let n = v.len();
        v.sort();
        v.dedup();
        assert_eq!(n, v.len());
    }

    #[test]
    fn status_formatting_and_enforcement_check() {
        let full = Status {
            mode: Mode::Strict,
            landlock: LandlockStatus::FullyEnforced,
            seccomp: "kill",
        };
        assert!(full.is_fully_enforced());
        assert_eq!(
            full.format_kv(),
            "SANDBOX mode=strict landlock=FullyEnforced seccomp=kill"
        );
        assert_eq!(
            full.format_text(),
            "sandbox, mode: strict, landlock: FullyEnforced, seccomp: kill"
        );

        let partial = Status {
            mode: Mode::Strict,
            landlock: LandlockStatus::PartiallyEnforced,
            seccomp: "kill",
        };
        assert!(!partial.is_fully_enforced());
        assert_eq!(
            partial.format_kv(),
            "SANDBOX mode=strict landlock=PartiallyEnforced seccomp=kill"
        );

        let none = Status {
            mode: Mode::Strict,
            landlock: LandlockStatus::NotEnforced,
            seccomp: "kill",
        };
        assert!(!none.is_fully_enforced());

        let off = Status {
            mode: Mode::Off,
            landlock: LandlockStatus::Off,
            seccomp: "off",
        };
        assert!(off.is_fully_enforced());
        assert_eq!(off.format_kv(), "SANDBOX mode=off landlock=off seccomp=off");
        assert_eq!(off.format_text(), "sandbox, off");
    }
}
