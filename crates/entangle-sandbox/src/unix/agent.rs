//! Child-side engagement of the agent-session sandbox (see [`crate::agent`]).
//!
//! Same discipline as the native-plugin path in the parent module: every
//! allocation happens in [`confine`] (the parent); the `pre_exec` hook runs
//! [`AgentChildSetup::run`], which only issues raw syscalls on data prepared
//! there.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::Arc;

use super::{apply_limits, cloexec_inherited_fds};
use crate::agent::paths::granted;
use crate::agent::{AgentFilesystem, AgentPlan, AgentProfile, AgentSandboxError};
use crate::cgroup::GroupEntry;
use crate::egress::{EgressChild, EgressEnforcement};
use crate::linux::listener::Listeners;
use crate::linux::{caps, landlock, seccomp, userns};
use crate::profile::ResourceLimits;

/// Pre-built state the forked child consumes.
struct AgentChildSetup {
    /// The group of the session.
    group: Option<GroupEntry>,
    limits: ResourceLimits,
    /// See [`AgentPlan::nproc`].
    nproc: bool,
    no_new_privs: bool,
    userns: Option<userns::IdMaps>,
    /// The listeners of the egress proxy, to open inside the namespace.
    listeners: Option<Listeners>,
    landlock: Option<OwnedFd>,
    seccomp: Option<seccomp::Filter>,
}

impl AgentChildSetup {
    /// Engage the sandbox on the calling process.
    ///
    /// Runs in the forked child between `fork` and `exec`. Async-signal-safe:
    /// only raw syscalls on fields built by the parent; no allocation, no
    /// locks. The first failure aborts the spawn.
    fn run(&self) -> io::Result<()> {
        // First, so that everything the child does counts.
        if let Some(group) = &self.group {
            group.join()?;
        }
        cloexec_inherited_fds()?;
        if let Some(maps) = &self.userns {
            // SAFETY: we are the single-threaded forked child.
            unsafe { userns::enter(maps)? };
        }
        if let Some(listeners) = &self.listeners {
            // SAFETY: forked child, inside the namespace it just entered,
            // before it gives up the capabilities it has there.
            unsafe { listeners.open()? };
        }
        apply_limits(&self.limits, self.nproc)?;
        if self.no_new_privs {
            // SAFETY: forked child, before exec.
            unsafe { caps::drop_all()? };
            // SAFETY: integer-only prctl.
            let r = unsafe {
                libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            if r != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if let Some(ruleset) = &self.landlock {
            // SAFETY: forked child, after NO_NEW_PRIVS, Landlock ruleset fd.
            unsafe { landlock::restrict_self(ruleset.as_raw_fd())? };
        }
        if let Some(filter) = &self.seccomp {
            // SAFETY: forked child, after NO_NEW_PRIVS; the program lives in
            // `self`, which outlives the call.
            unsafe { filter.install()? };
        }
        Ok(())
    }
}

/// See [`crate::agent::confine_agent_command`].
pub(crate) fn confine(
    cmd: &mut Command,
    profile: &AgentProfile,
    plan: &AgentPlan,
    egress: Option<EgressChild>,
    group: Option<GroupEntry>,
) -> Result<(), AgentSandboxError> {
    if !plan.engages_anything() {
        return Ok(());
    }
    // Inside the namespace the agent may listen and connect as it likes.
    let tcp_only = plan.egress == EgressEnforcement::LandlockPort;
    let ports: Vec<u16> = egress
        .iter()
        .flat_map(|e| std::iter::once(e.proxy_port).chain(e.gateway_port))
        .collect();
    let landlock = match &plan.filesystem {
        AgentFilesystem::Landlock { abi } => {
            let lp = granted(profile)?;
            Some(
                landlock::build_ruleset(
                    &lp,
                    *abi,
                    tcp_only.then_some(ports.as_slice()),
                    plan.scopes,
                )
                .map_err(|e| AgentSandboxError::Setup(e.to_string()))?,
            )
        }
        AgentFilesystem::Seatbelt { .. } | AgentFilesystem::NotConfined { .. } => None,
    };
    let seccomp = if plan.seccomp {
        Some(
            seccomp::agent::filter(seccomp::agent::AgentRules {
                unix: plan.unix_sockets,
                tcp_only,
                group: group.is_some(),
            })
            .ok_or_else(|| {
                AgentSandboxError::Setup("no syscall table for this architecture".into())
            })?,
        )
    } else {
        None
    };
    let setup = Arc::new(AgentChildSetup {
        group,
        limits: profile.limits.clone(),
        nproc: plan.nproc,
        no_new_privs: plan.no_new_privs,
        userns: (plan.egress == EgressEnforcement::Namespace).then(userns::IdMaps::identity),
        listeners: egress.and_then(|e| e.listeners),
        landlock,
        seccomp,
    });
    // SAFETY: `AgentChildSetup::run` is async-signal-safe (raw syscalls on
    // data prepared above; no allocation, no locks), which is the contract
    // `pre_exec` requires in a possibly multi-threaded parent.
    unsafe {
        cmd.pre_exec(move || setup.run());
    }
    Ok(())
}
