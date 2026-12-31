//! Whether `RLIMIT_NPROC` limits the processes of one sandbox.
//!
//! The kernel counts processes for each user. A limit on one plugin is only
//! useful where the count is kept for each user namespace (since Linux 5.14),
//! because otherwise every process of the daemon's user counts too. It also
//! does not apply to root at all, not even to root in a namespace. Both are
//! found by trying, not by the version of the kernel.

use super::fork::in_child;
use super::userns::{enter, IdMaps};

/// Set the soft limit only, so that it can be raised again.
/// Async-signal-safe.
fn set_soft_limit(processes: libc::rlim_t) -> bool {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is valid for both calls.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NPROC, &mut limit) != 0 || limit.rlim_max < processes {
            return false;
        }
        limit.rlim_cur = processes;
        libc::setrlimit(libc::RLIMIT_NPROC, &limit) == 0
    }
}

/// Whether the calling process can fork now. Async-signal-safe.
fn can_fork() -> bool {
    // SAFETY: the child does nothing but exit.
    unsafe { in_child(|| 0) == Some(0) }
}

/// Whether a process limit set inside a namespace of its own counts the
/// processes in it and no others.
///
/// A child enters a namespace, where it is alone. With a limit of 1 it must
/// not be able to fork (it can, if it is root), and with a limit of 2 it must
/// (it cannot, if the daemon's processes count too).
pub(crate) fn probe() -> bool {
    let maps = IdMaps::identity();
    // SAFETY: only system calls on memory prepared before the fork.
    let code = unsafe {
        in_child(|| {
            let counted = enter(&maps).is_ok()
                && set_soft_limit(1)
                && !can_fork()
                && set_soft_limit(2)
                && can_fork();
            libc::c_int::from(!counted)
        })
    };
    code == Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_does_not_apply_to_root() {
        // SAFETY: cannot fail.
        if unsafe { libc::getuid() } == 0 {
            assert!(!probe());
        }
    }
}
