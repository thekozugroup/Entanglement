//! Limits of an agent session: CPU time, processes and memory, from the
//! options of `entangle agent run` and from `[agent]` in the user's own
//! `config.toml`. All are off unless asked for.
//!
//! An rlimit holds for one process. With `--sandbox-cgroup` the session gets a
//! control group ([`entangle_sandbox::cgroup`]), and the limits hold for the
//! agent and everything it starts together. MCP servers are started by the
//! gateway and are not counted.

use anyhow::{bail, Context as _, Result};
use entangle_sandbox::cgroup::{discover, CgroupState};
use entangle_sandbox::{AgentPlan, Controllers, GroupLimits, InvocationGroup, Platform};
use std::ops::RangeInclusive;

/// `--sandbox-max-cpu-secs`: at most a year.
pub(crate) const CPU_SECS: RangeInclusive<i64> = 1..=31_536_000;
/// `--sandbox-max-processes`.
pub(crate) const PROCESSES: RangeInclusive<i64> = 1..=65_536;

/// Exit status of a session that was ended at its CPU time: that of a process
/// killed with SIGKILL.
pub(crate) const ENDED: i32 = 137;

/// What the user asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionLimits {
    /// CPU time in seconds.
    pub cpu_secs: Option<u64>,
    /// Processes and threads.
    pub processes: Option<u64>,
    /// A control group for the session.
    pub cgroup: bool,
}

impl SessionLimits {
    /// These options, completed from config.toml. A file that cannot be read
    /// is an error: a limit in it would be missing without a word.
    pub(crate) fn or_configured(self) -> Result<Self> {
        let path = crate::config::config_path();
        let config = crate::config::load(&path).with_context(|| {
            format!(
                "reading the limits of agent sessions from {}",
                path.display()
            )
        })?;
        self.or(&config.agent)
    }

    fn or(self, config: &crate::config::AgentConfig) -> Result<Self> {
        let checked = |key: &str, value: Option<i64>, range: RangeInclusive<i64>| match value {
            Some(v) if !range.contains(&v) => bail!(
                "ENTANGLE-E0990: [agent] {key} = {v} is out of range: use {} to {}",
                range.start(),
                range.end()
            ),
            v => Ok(v.and_then(|v| u64::try_from(v).ok())),
        };
        let cpu = checked("max_cpu_time_secs", config.max_cpu_time_secs, CPU_SECS)?;
        let processes = checked("max_processes", config.max_processes, PROCESSES)?;
        Ok(Self {
            cpu_secs: self.cpu_secs.or(cpu),
            processes: self.processes.or(processes),
            cgroup: self.cgroup || config.cgroup,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Make the control group of the session, and say what holds. A limit that
    /// cannot be enforced is a warning, or with `required` (`--require-sandbox`)
    /// the end (`ENTANGLE-E0680`).
    pub(crate) fn engage(
        &self,
        plan: &AgentPlan,
        memory_bytes: Option<u64>,
        required: bool,
    ) -> Result<Option<InvocationGroup>> {
        if self.is_empty() {
            return Ok(None);
        }
        let state = if self.cgroup {
            discover()
        } else {
            CgroupState::Off
        };
        let linux = entangle_sandbox::probe().platform == Platform::Linux;
        let (holds, missing) = self.describe(plan, memory_bytes, &state, linux);
        if required && !missing.is_empty() {
            bail!(
                "ENTANGLE-E0680: --require-sandbox: this host cannot enforce every limit you \
                 asked for: {}; the agent was not started",
                missing.join("; ")
            );
        }
        for text in missing {
            eprintln!("warning: {text}");
        }
        if !holds.is_empty() {
            eprintln!("limits: {}", holds.join("; "));
        }
        let group = state
            .parent()
            .map(|parent| {
                parent.create(&GroupLimits {
                    memory_bytes,
                    max_processes: self.processes,
                    cpu_time_secs: self.cpu_secs,
                    // The kernel ends one process, as it does without a
                    // group, and the user keeps the session.
                    oom_kill_all: false,
                })
            })
            .transpose()?;
        Ok(group)
    }

    /// What holds in a session with `plan` and `state`, and what does not.
    fn describe(
        &self,
        plan: &AgentPlan,
        memory_bytes: Option<u64>,
        state: &CgroupState,
        linux: bool,
    ) -> (Vec<String>, Vec<String>) {
        let (mut holds, mut missing) = (Vec::new(), Vec::new());
        if !linux {
            missing.push("limits of a session are enforced on Linux only".to_owned());
            return (holds, missing);
        }
        let on: Controllers = state.parent().map(|p| p.controllers()).unwrap_or_default();
        let grouped = state.parent().is_some();
        if let CgroupState::Unavailable(reason) = state {
            missing.push(format!(
                "--sandbox-cgroup: this session has no control group: {reason}. See \
                 docs/agents.md, \"Limits of a session\""
            ));
        }
        if let Some(n) = self.cpu_secs {
            holds.push(if grouped {
                format!("{n} s of CPU time for the agent and everything it starts")
            } else {
                format!(
                    "{n} s of CPU time for each process (a child starts at zero; \
                     --sandbox-cgroup counts all together)"
                )
            });
        }
        if let Some(n) = self.processes {
            if on.pids || plan.nproc {
                holds.push(format!("{n} processes and threads"));
            } else {
                missing.push(format!(
                    "the limit of {n} processes has no effect: it needs --sandbox-cgroup with the \
                     pids controller, or a session that is not started by root, with a network \
                     namespace (not --net open) and Linux 5.14"
                ));
            }
        }
        if let (true, Some(bytes)) = (grouped, memory_bytes) {
            if on.memory {
                holds.push(format!(
                    "{} MiB of memory for the agent and everything it starts",
                    bytes >> 20
                ));
            } else {
                missing.push(
                    "--sandbox-max-memory-mb holds for each process only: the control group has \
                     no memory controller"
                        .to_owned(),
                );
            }
        }
        if grouped {
            holds.push("every process of the session ends with it".to_owned());
            if !plan.filesystem_confined() {
                missing.push(
                    "the agent can lift the limits of its control group and leave the group: its \
                     file access is not restricted"
                        .to_owned(),
                );
            }
        }
        (holds, missing)
    }
}

/// Wait until the session used up its CPU time, and say so. Never returns
/// without a group or a limit.
pub(crate) async fn cpu_used_up(group: Option<&InvocationGroup>) {
    let Some(group) = group else {
        return std::future::pending().await;
    };
    match group.cpu_exceeded().await {
        Ok(()) => eprintln!("{}", cpu_message(group)),
        Err(e) => eprintln!("the agent session was ended: {e}"),
    }
}

fn cpu_message(group: &InvocationGroup) -> String {
    format!(
        "ENTANGLE-E0993: the agent session was ended: the agent and what it started used up \
         their {} s of CPU time (--sandbox-max-cpu-secs or [agent] max_cpu_time_secs)",
        group.limits().cpu_time_secs.unwrap_or_default()
    )
}

/// Whether an agent that ended with `code` was killed at the CPU limit of its
/// own process, which is the same number; says so.
pub(crate) fn killed_at_cpu_limit(group: Option<&InvocationGroup>, code: i32) -> bool {
    let killed = code == ENDED && group.is_some_and(InvocationGroup::cpu_used_up);
    if let (true, Some(group)) = (killed, group) {
        eprintln!("{}", cpu_message(group));
    }
    killed
}

/// End what is left of the session and remove its group.
pub(crate) async fn close(group: Option<InvocationGroup>) {
    let Some(group) = group else { return };
    let killed = group.oom_kills();
    if killed > 0 {
        eprintln!(
            "warning: the kernel ended {killed} process(es) of this session at its memory limit \
             (--sandbox-max-memory-mb)"
        );
    }
    group.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;

    fn plan(nproc: bool) -> AgentPlan {
        let host = entangle_sandbox::HostSupport {
            platform: Platform::Linux,
            landlock_abi: Some(7),
            user_namespaces: true,
            net_namespace: true,
            nproc_per_namespace: nproc,
            seccomp: true,
            bubblewrap: None,
            bubblewrap_runs: None,
            sandbox_exec: None,
        };
        entangle_sandbox::agent_plan(&host, Default::default())
    }

    #[test]
    fn options_win_over_config_toml_and_its_values_are_checked() {
        let config = AgentConfig {
            max_cpu_time_secs: Some(50),
            max_processes: Some(60),
            cgroup: true,
            ..AgentConfig::default()
        };
        let none = SessionLimits::default().or(&config).unwrap();
        assert_eq!((none.cpu_secs, none.processes), (Some(50), Some(60)));
        assert!(none.cgroup);
        let options = SessionLimits {
            cpu_secs: Some(5),
            processes: None,
            cgroup: false,
        };
        let both = options.or(&config).unwrap();
        assert_eq!((both.cpu_secs, both.processes), (Some(5), Some(60)));
        let empty = SessionLimits::default()
            .or(&AgentConfig::default())
            .unwrap();
        assert!(empty.is_empty());

        for (cpu, processes, ok) in [
            (1, 1, true),
            (31_536_000, 65_536, true),
            (0, 1, false),
            (-1, 1, false),
            (31_536_001, 1, false),
            (1, 0, false),
            (1, 65_537, false),
        ] {
            let config = AgentConfig {
                max_cpu_time_secs: Some(cpu),
                max_processes: Some(processes),
                ..AgentConfig::default()
            };
            let r = SessionLimits::default().or(&config);
            assert_eq!(r.is_ok(), ok, "{cpu} {processes}");
            if let Err(e) = r {
                assert!(e.to_string().contains("ENTANGLE-E0990"), "{e}");
            }
        }
    }

    #[test]
    fn a_limit_that_does_not_hold_is_named() {
        let limits = SessionLimits {
            cpu_secs: Some(5),
            processes: Some(9),
            cgroup: false,
        };
        let (holds, missing) = limits.describe(&plan(true), None, &CgroupState::Off, true);
        assert!(holds[0].contains("each process"), "{holds:?}");
        assert_eq!(holds[1], "9 processes and threads");
        assert!(missing.is_empty(), "{missing:?}");

        let (_, missing) = limits.describe(&plan(false), None, &CgroupState::Off, true);
        assert!(missing[0].contains("no effect"), "{missing:?}");

        let refused = CgroupState::Unavailable("nobody delegated one".into());
        let (_, missing) = limits.describe(&plan(true), None, &refused, true);
        assert!(missing[0].contains("nobody delegated one"), "{missing:?}");

        let (holds, missing) = limits.describe(&plan(false), None, &CgroupState::Off, false);
        assert!(holds.is_empty() && missing[0].contains("Linux only"));
    }
}
