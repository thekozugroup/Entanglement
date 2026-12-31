//! The seccomp program of an agent session (see [`crate::agent`]).
//!
//! Narrower than the native-plugin program in the parent module: an agent
//! is an interactive tool that runs shells, so process groups, sessions and
//! keyrings are left alone. What it refuses:
//!
//! ```text
//!   arch != native            -> KILL_PROCESS   (no i386/x32 bypass)
//!   nr has the x32 bit        -> ERRNO(EPERM)   (x86_64 only)
//!   nr == io_uring_setup      -> ERRNO(EPERM)   (io_uring can create sockets)
//!   nr == clone3              -> ERRNO(ENOSYS)  (libc falls back to clone)
//!   nr == setns               -> ERRNO(EPERM)
//!   nr == unshare|clone with a CLONE_NEW* flag -> ERRNO(EPERM)
//!   nr == prlimit64 on pid != 0   -> ERRNO(EPERM)   (limits of other processes)
//!   in a session with a control group:
//!     nr == sched_set{param,scheduler,affinity,attr} on pid != 0
//!                                   -> ERRNO(EPERM)
//!     nr == setpriority unless (PROCESS, 0) -> ERRNO(EPERM)
//!   nr == ioctl:
//!     request is TIOCSTI | TIOCLINUX  -> ERRNO(EPERM)   (terminal input injection)
//!     otherwise                       -> ALLOW
//!   nr == socket|socketpair:
//!     AF_UNIX:
//!       Unix sockets were allowed     -> ALLOW
//!       socketpair of type SOCK_STREAM | SOCK_SEQPACKET -> ALLOW
//!       otherwise                     -> ERRNO(EACCES)
//!     AF_NETLINK:
//!       protocol == NETLINK_ROUTE     -> ALLOW          (getaddrinfo, `ip`)
//!       otherwise                     -> ERRNO(EACCES)
//!     AF_INET | AF_INET6:
//!       type is SOCK_RAW | SOCK_PACKET -> ERRNO(EACCES)
//!       only Landlock limits connections, and the socket is not TCP
//!                                      -> ERRNO(EACCES)
//!       otherwise                      -> ALLOW
//!     any other family                -> ERRNO(EACCES)
//!   nr == sendto|sendmsg|sendmmsg with MSG_FASTOPEN, where only Landlock limits
//!   connections               -> ERRNO(EOPNOTSUPP)
//!   otherwise                 -> ALLOW
//! ```

use super::{
    deny, deny_fast_open, flags_block, guarded, jump, self_only_block, socket_block, stmt,
    which_who_block, Arch, Filter, Sockets, CSIGNAL, JEQ_K, LD_W_ABS, NAMESPACE_FLAGS, NATIVE,
    OFF_ARCH, OFF_ARG1_LO, OFF_NR, PRIO_PROCESS, RET_ALLOW, RET_ENOSYS, RET_EPERM, RET_K,
    RET_KILL_PROCESS, X32_SYSCALL_BIT,
};

const JGE_K: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;

/// `SOCK_PACKET` (obsolete packet interface on `AF_INET`).
const SOCK_PACKET: libc::c_int = 10;

/// `TIOCSTI`: push a byte into the terminal's input queue.
const TIOCSTI: u32 = 0x5412;
/// `TIOCLINUX`: virtual-console subcommands, including paste-selection.
const TIOCLINUX: u32 = 0x541C;

/// `ioctl` is not in the shared [`super::Nr`] table (the native-plugin
/// program does not filter it): 16 on x86_64, 29 in the generic table that
/// aarch64 and riscv64 use.
fn ioctl_nr(arch: Arch) -> u32 {
    if arch.audit_arch == super::X86_64.audit_arch {
        16
    } else {
        29
    }
}

/// Block for `ioctl`: the kernel takes the request as `unsigned int`, so the
/// low word of `args[1]` is the whole request.
fn ioctl_block() -> [libc::sock_filter; 5] {
    [
        stmt(LD_W_ABS, OFF_ARG1_LO),
        jump(JEQ_K, TIOCSTI, 2, 0),
        jump(JEQ_K, TIOCLINUX, 1, 0),
        stmt(RET_K, RET_ALLOW),
        stmt(RET_K, RET_EPERM),
    ]
}

/// What differs between sessions. The sockets are those that the agent may
/// create, besides `NETLINK_ROUTE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AgentRules {
    /// `AF_UNIX`. Otherwise only connected pairs, which runtimes use for the
    /// pipes to their children: such a pair cannot be pointed at another
    /// socket, but a `SOCK_DGRAM` pair can send to any of them.
    pub(crate) unix: bool,
    /// Landlock's TCP rules are all that limits connections, so every IP
    /// socket has to be a TCP socket.
    pub(crate) tcp_only: bool,
    /// The session has a control group. The process that counts its CPU time
    /// has to run in time, so the agent may change priority, scheduling and
    /// processor affinity only for itself, with pid 0.
    pub(crate) group: bool,
}

impl AgentRules {
    /// The rules for `socket` and for `socketpair`.
    fn sockets(self) -> [Vec<(libc::c_int, Sockets)>; 2] {
        let ip = if self.tcp_only {
            Sockets::Tcp
        } else {
            Sockets::NotTypes(&[libc::SOCK_RAW, SOCK_PACKET])
        };
        let common = vec![
            (libc::AF_INET, ip),
            (libc::AF_INET6, ip),
            (libc::AF_NETLINK, Sockets::Protocol(libc::NETLINK_ROUTE)),
        ];
        let (mut socket, mut pair) = (common.clone(), common);
        if self.unix {
            socket.push((libc::AF_UNIX, Sockets::Any));
            pair.push((libc::AF_UNIX, Sockets::Any));
        } else {
            let connected = Sockets::Types(&[libc::SOCK_STREAM, libc::SOCK_SEQPACKET]);
            pair.push((libc::AF_UNIX, connected));
        }
        [socket, pair]
    }
}

/// Assemble the agent program for `arch`.
pub(crate) fn assemble(arch: Arch, rules: AgentRules) -> Vec<libc::sock_filter> {
    let nr = arch.nr;
    let mut p = vec![
        stmt(LD_W_ABS, OFF_ARCH),
        jump(JEQ_K, arch.audit_arch, 1, 0),
        stmt(RET_K, RET_KILL_PROCESS),
        stmt(LD_W_ABS, OFF_NR),
    ];
    if arch.has_x32 {
        p.push(jump(JGE_K, X32_SYSCALL_BIT, 0, 1));
        p.push(stmt(RET_K, RET_EPERM));
    }
    deny(&mut p, nr.io_uring_setup, RET_EPERM);
    deny(&mut p, nr.clone3, RET_ENOSYS);
    deny(&mut p, nr.setns, RET_EPERM);
    guarded(&mut p, nr.unshare, &flags_block(NAMESPACE_FLAGS));
    guarded(&mut p, nr.clone, &flags_block(NAMESPACE_FLAGS & !CSIGNAL));
    // The process that counts the CPU time of the session runs as the same
    // user, and Landlock does not hook this call. `ulimit` uses pid 0.
    guarded(&mut p, nr.prlimit64, &self_only_block());
    if rules.group {
        for call in [
            nr.sched_setparam,
            nr.sched_setscheduler,
            nr.sched_setaffinity,
            nr.sched_setattr,
        ] {
            guarded(&mut p, call, &self_only_block());
        }
        guarded(&mut p, nr.setpriority, &which_who_block(PRIO_PROCESS));
    }
    guarded(&mut p, ioctl_nr(arch), &ioctl_block());
    let [socket, pair] = rules.sockets();
    guarded(&mut p, nr.socket, &socket_block(&socket));
    guarded(&mut p, nr.socketpair, &socket_block(&pair));
    if rules.tcp_only {
        deny_fast_open(&mut p, &nr);
    }
    p.push(stmt(RET_K, RET_ALLOW));
    p
}

/// The agent filter for the running architecture, or `None` if this crate
/// has no syscall table for it.
pub(crate) fn filter(rules: AgentRules) -> Option<Filter> {
    NATIVE.map(|arch| Filter {
        prog: assemble(arch, rules),
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{refuses_fast_open, run3};
    use super::super::{AARCH64, RET_EACCES, X86_64};
    use super::*;

    fn run(prog: &[libc::sock_filter], arch: u32, nr: u32, arg0: u32, arg1: u32) -> u32 {
        run3(prog, arch, nr, [arg0, arg1, 0])
    }

    #[test]
    fn socket_families_and_types() {
        for arch in [X86_64, AARCH64] {
            let p = assemble(arch, AgentRules::default());
            let sock =
                |fam: i32, ty: i32| run(&p, arch.audit_arch, arch.nr.socket, fam as u32, ty as u32);
            let pair = |fam: i32, ty: i32| {
                run(
                    &p,
                    arch.audit_arch,
                    arch.nr.socketpair,
                    fam as u32,
                    ty as u32,
                )
            };
            // What an agent needs.
            assert_eq!(
                pair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC),
                RET_ALLOW
            );
            assert_eq!(
                sock(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK),
                RET_ALLOW
            );
            assert_eq!(
                sock(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC),
                RET_ALLOW
            );
            // getaddrinfo opens a raw NETLINK_ROUTE socket.
            assert_eq!(
                sock(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC),
                RET_ALLOW
            );
            // Raw and packet sockets.
            assert_eq!(sock(libc::AF_INET, libc::SOCK_RAW), RET_EACCES);
            assert_eq!(
                sock(libc::AF_INET6, libc::SOCK_RAW | libc::SOCK_CLOEXEC),
                RET_EACCES
            );
            assert_eq!(sock(libc::AF_INET, SOCK_PACKET), RET_EACCES);
            assert_eq!(sock(libc::AF_PACKET, libc::SOCK_RAW), RET_EACCES);
            assert_eq!(sock(libc::AF_PACKET, libc::SOCK_DGRAM), RET_EACCES);
            // Families an agent does not need.
            for fam in [
                libc::AF_BLUETOOTH,
                libc::AF_CAN,
                libc::AF_ALG,
                libc::AF_VSOCK,
                libc::AF_XDP,
            ] {
                assert_eq!(sock(fam, libc::SOCK_STREAM), RET_EACCES, "family {fam}");
                assert_eq!(pair(fam, libc::SOCK_STREAM), RET_EACCES, "family {fam}");
            }
        }
    }

    /// Unix sockets lead to D-Bus, Docker, the ssh-agent and other programs
    /// outside the sandbox. Runtimes need connected pairs for their children.
    #[test]
    fn unix_sockets_are_pairs_unless_allowed() {
        const UNIX: u32 = libc::AF_UNIX as u32;
        let types = [
            (libc::SOCK_STREAM, true),
            (libc::SOCK_SEQPACKET, true),
            (libc::SOCK_DGRAM, false),
            // The kernel makes a datagram socket of it.
            (libc::SOCK_RAW, false),
        ];
        for arch in [X86_64, AARCH64] {
            for unix in [false, true] {
                let p = assemble(
                    arch,
                    AgentRules {
                        unix,
                        ..AgentRules::default()
                    },
                );
                let call = |nr, ty: i32| {
                    let ty = (ty | libc::SOCK_CLOEXEC) as u32;
                    run(&p, arch.audit_arch, nr, UNIX, ty) == RET_ALLOW
                };
                for (ty, connected) in types {
                    assert_eq!(call(arch.nr.socket, ty), unix, "socket {ty}");
                    assert_eq!(call(arch.nr.socketpair, ty), unix || connected, "pair {ty}");
                }
            }
        }
    }

    #[test]
    fn with_landlock_rules_every_ip_socket_is_tcp() {
        const MPTCP: u32 = 262;
        for arch in [X86_64, AARCH64] {
            let elsewhere = assemble(arch, AgentRules::default());
            assert!(!refuses_fast_open(&elsewhere, arch));
            let p = assemble(
                arch,
                AgentRules {
                    tcp_only: true,
                    ..AgentRules::default()
                },
            );
            assert!(refuses_fast_open(&p, arch));
            let socket = |family: i32, ty: i32, protocol: u32| {
                let args = [family as u32, ty as u32, protocol];
                run3(&p, arch.audit_arch, arch.nr.socket, args)
            };
            for family in [libc::AF_INET, libc::AF_INET6] {
                assert_eq!(socket(family, libc::SOCK_STREAM, 0), RET_ALLOW);
                assert_eq!(socket(family, libc::SOCK_STREAM, 6), RET_ALLOW);
                assert_eq!(socket(family, libc::SOCK_STREAM, MPTCP), RET_EACCES);
                assert_eq!(socket(family, libc::SOCK_DGRAM, 0), RET_EACCES);
                assert_eq!(socket(family, libc::SOCK_RAW, 1), RET_EACCES);
            }
        }
    }

    #[test]
    fn namespaces_io_uring_and_foreign_architectures_are_refused() {
        let a = X86_64;
        let p = assemble(a, AgentRules::default());
        let call = |nr: u32, arg0: u32| run(&p, a.audit_arch, nr, arg0, 0);
        assert_eq!(call(a.nr.io_uring_setup, 0), RET_EPERM);
        assert_eq!(call(a.nr.clone3, 0), RET_ENOSYS);
        assert_eq!(call(a.nr.setns, 0), RET_EPERM);
        assert_eq!(call(a.nr.unshare, libc::CLONE_NEWUSER as u32), RET_EPERM);
        assert_eq!(call(a.nr.unshare, libc::CLONE_FILES as u32), RET_ALLOW);
        assert_eq!(call(a.nr.clone, libc::CLONE_NEWNET as u32), RET_EPERM);
        // An ordinary fork (exit signal SIGCHLD in the low byte).
        assert_eq!(call(a.nr.clone, libc::SIGCHLD as u32), RET_ALLOW);
        assert_eq!(
            run(&p, AARCH64.audit_arch, a.nr.socket, 2, 1),
            RET_KILL_PROCESS
        );
        assert_eq!(call(a.nr.socket | X32_SYSCALL_BIT, 2), RET_EPERM);
    }

    /// TIOCSTI / TIOCLINUX push input into the controlling terminal; the
    /// agent shares the user's terminal, so both are refused. Other ioctls
    /// (window size, raw mode) still work.
    #[test]
    fn terminal_injection_ioctls_are_refused() {
        // ioctl is 16 on x86_64, 29 in the generic table (aarch64, riscv64).
        for (arch, ioctl) in [(X86_64, 16u32), (AARCH64, 29u32)] {
            let p = assemble(arch, AgentRules::default());
            let io = |req: u32| run(&p, arch.audit_arch, ioctl, 0, req);
            assert_eq!(io(libc::TIOCSTI as u32), RET_EPERM);
            assert_eq!(io(0x541C), RET_EPERM); // TIOCLINUX
            assert_eq!(io(libc::TIOCGWINSZ as u32), RET_ALLOW);
            assert_eq!(io(libc::TCGETS as u32), RET_ALLOW);
        }
    }

    #[test]
    fn ioctl_number_matches_libc() {
        if let Some(arch) = super::super::NATIVE {
            assert_eq!(libc::c_long::from(ioctl_nr(arch)), libc::SYS_ioctl);
        }
    }

    /// Only NETLINK_ROUTE (what getaddrinfo and `ip` use) is allowed among
    /// netlink protocols.
    #[test]
    fn only_netlink_route_is_allowed() {
        for arch in [X86_64, AARCH64] {
            let p = assemble(arch, AgentRules::default());
            let nl = |proto: i32| {
                run3(
                    &p,
                    arch.audit_arch,
                    arch.nr.socket,
                    [
                        libc::AF_NETLINK as u32,
                        (libc::SOCK_RAW | libc::SOCK_CLOEXEC) as u32,
                        proto as u32,
                    ],
                )
            };
            assert_eq!(nl(libc::NETLINK_ROUTE), RET_ALLOW);
            for proto in [
                libc::NETLINK_AUDIT,
                libc::NETLINK_KOBJECT_UEVENT,
                libc::NETLINK_NETFILTER,
                libc::NETLINK_SOCK_DIAG,
                libc::NETLINK_GENERIC,
            ] {
                assert_eq!(nl(proto), RET_EACCES, "protocol {proto}");
            }
        }
    }

    #[test]
    fn limits_of_other_processes_are_refused() {
        for arch in [X86_64, AARCH64] {
            let p = assemble(arch, AgentRules::default());
            let on = |pid: u32| run(&p, arch.audit_arch, arch.nr.prlimit64, pid, 0);
            assert_eq!(on(0), RET_ALLOW);
            assert_eq!(on(1234), RET_EPERM);
        }
    }

    #[test]
    fn with_a_control_group_the_agent_schedules_only_itself() {
        const PROCESS: u32 = libc::PRIO_PROCESS as u32;
        const GROUP: u32 = libc::PRIO_PGRP as u32;
        const USER: u32 = libc::PRIO_USER as u32;
        for arch in [X86_64, AARCH64] {
            for (group, other) in [(false, RET_ALLOW), (true, RET_EPERM)] {
                let rules = AgentRules {
                    group,
                    ..AgentRules::default()
                };
                let p = assemble(arch, rules);
                let call = |nr, arg0, arg1| run(&p, arch.audit_arch, nr, arg0, arg1);
                for nr in [
                    arch.nr.sched_setparam,
                    arch.nr.sched_setscheduler,
                    arch.nr.sched_setaffinity,
                    arch.nr.sched_setattr,
                ] {
                    assert_eq!(call(nr, 0, 1), RET_ALLOW, "nr {nr}");
                    assert_eq!(call(nr, 1234, 1), other, "nr {nr}");
                }
                let nr = arch.nr.setpriority;
                assert_eq!(call(nr, PROCESS, 0), RET_ALLOW);
                for (which, who) in [(PROCESS, 1234), (GROUP, 0), (USER, 0)] {
                    assert_eq!(call(nr, which, who), other, "which {which}, who {who}");
                }
            }
        }
    }

    /// Unlike the native-plugin program: job control and sessions work.
    #[test]
    fn process_groups_sessions_and_everything_else_are_allowed() {
        let a = X86_64;
        let p = assemble(a, AgentRules::default());
        for nr in [a.nr.setsid, a.nr.setpgid, a.nr.keyctl, a.nr.setpriority] {
            assert_eq!(run(&p, a.audit_arch, nr, 1234, 0), RET_ALLOW, "nr {nr}");
        }
        assert_eq!(run(&p, a.audit_arch, 0, 0, 0), RET_ALLOW); // read
    }
}
