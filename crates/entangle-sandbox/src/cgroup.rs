//! Groups of control group v2: one for each invocation, below a directory
//! that systemd gave to this service.
//!
//! An rlimit holds for one process. A group holds for a process and all its
//! descendants together: how many there are, their memory, their processor
//! time, and that they all end.
//!
//! # Where the groups are
//! [`discover`] uses only the parent of the group that this process is in, and
//! only when that parent is delegated: systemd marks a unit with `Delegate=`,
//! and the parent and its control files belong to this user. Ownership alone
//! proves nothing for root, who owns every group. With `DelegateSubgroup=`
//! (systemd 254) the service itself runs in a group below the unit, so the
//! unit's own group has no processes and can give controllers to its children.
//! This process never moves to another group; each child joins its group before
//! it does anything else.
//!
//! ```text
//! /sys/fs/cgroup/system.slice/entangled.service/   delegated, no processes
//!   daemon/                                        this process
//!   entangle.812.4026531836.4711.17/               one invocation
//! ```
//!
//! # Names
//! `entangle.<pid>.<PID namespace>.<start time>.<number>` names the process
//! that owns the group. [`GroupParent::open`] removes the groups whose owner is
//! gone, with everything that still runs in them. A group whose owner lives, or
//! may live, stays, so two processes can share a parent. A process cannot tell
//! whether one of another PID namespace lives, so those groups stay until the
//! unit ends.
//!
//! # What it is not
//! No limit on processor time per second (`cpu.max`), disk traffic or disk
//! space, and none on all invocations together: the limits of the unit bound
//! those. A process that somebody else starts on request (the Docker daemon,
//! the user's service manager) is not in the group.

use std::sync::Arc;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod mounts;
#[cfg(not(target_os = "linux"))]
mod other;

#[cfg(target_os = "linux")]
pub use linux::{GroupEntry, GroupParent, InvocationGroup};
#[cfg(target_os = "linux")]
pub use mounts::overlaps_mount;
#[cfg(not(target_os = "linux"))]
pub use other::{overlaps_mount, GroupEntry, GroupParent, InvocationGroup};

/// Whether invocations get a group.
#[derive(Clone, Debug, Default)]
pub enum CgroupState {
    /// Not asked for.
    #[default]
    Off,
    /// Asked for, and not possible here, with the reason.
    Unavailable(String),
    /// Possible.
    Ready(Arc<GroupParent>),
}

impl CgroupState {
    /// The parent of the groups, if there is one.
    pub fn parent(&self) -> Option<&Arc<GroupParent>> {
        match self {
            CgroupState::Ready(parent) => Some(parent),
            CgroupState::Off | CgroupState::Unavailable(_) => None,
        }
    }
}

/// The limits of one group. `None` sets no limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupLimits {
    /// Memory of all processes together, without swap.
    pub memory_bytes: Option<u64>,
    /// Processes and threads.
    pub max_processes: Option<u64>,
    /// Processor time of all processes together. The kernel has no such limit;
    /// see [`InvocationGroup::cpu_exceeded`].
    pub cpu_time_secs: Option<u64>,
    /// At the memory limit the kernel ends every process of the group, not
    /// only one.
    pub oom_kill_all: bool,
}

/// What a [`GroupParent`] can limit. Processor time is always counted, and a
/// group can always be ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Controllers {
    /// The number of processes.
    pub pids: bool,
    /// Memory.
    pub memory: bool,
    /// Swap. Without it a group at its memory limit can use swap space.
    pub swap: bool,
}

/// Find the directory for the groups of this process. Never
/// [`CgroupState::Off`].
///
/// It reads `/proc` and tries one group, so call it once, at the start.
pub fn discover() -> CgroupState {
    #[cfg(target_os = "linux")]
    {
        match linux::discover() {
            Ok(parent) => CgroupState::Ready(parent),
            Err(reason) => CgroupState::Unavailable(reason),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        CgroupState::Unavailable("control groups are a feature of Linux".to_owned())
    }
}
