//! A forked child that runs one function, for probes.

use std::io;

/// Run `child` in a forked child and return its exit code, or `None` when the
/// child could not be made or did not exit by itself.
///
/// # Safety
/// `child` runs in a process that has one thread of a process that may have
/// had many: it may only call async-signal-safe functions, and must not
/// allocate or take a lock.
pub(crate) unsafe fn in_child(child: impl FnOnce() -> libc::c_int) -> Option<libc::c_int> {
    // SAFETY: the caller promises that the child branch is async-signal-safe.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return None;
    }
    if pid == 0 {
        let code = child();
        // SAFETY: `_exit` never returns and runs no atexit handlers.
        unsafe { libc::_exit(code) };
    }
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: waiting for the child just forked; valid out-pointer.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            break;
        }
        if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return None;
    }
    libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_passed_on_and_signals_are_not() {
        // SAFETY: the children only make one system call.
        unsafe {
            assert_eq!(in_child(|| 7), Some(7));
            assert_eq!(in_child(|| libc::raise(libc::SIGKILL)), None);
        }
    }
}
