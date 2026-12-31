//! Limits of an agent session: CPU time, processes and memory, from the
//! options of `entangle agent run` and from `[agent]` in the user's own
//! `config.toml`. All are off unless asked for.
//!
//! An rlimit holds for one process. With `--sandbox-cgroup` the session gets a
//! control group ([`entangle_sandbox::cgroup`]), and the limits hold for the
//! agent and everything it starts together. MCP servers are started by the
//! gateway and are not counted.

use super::agent_sandbox::Engaged;
use anyhow::{bail, Context as _, Result};
use entangle_bin::config::AgentSection;
use entangle_sandbox::cgroup::{discover, CgroupState};
use entangle_sandbox::{AgentPlan, Controllers, GroupLimits, InvocationGroup, Platform};
use std::ops::RangeInclusive;
use std::sync::Arc;

mod watch;
use watch::Watch;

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
    /// is an error: a limit in it would be missing without a word. It is read
    /// as the daemon reads it, because the CLI's own type ignores sections that
    /// it does not know, and `[agents]` is one.
    pub(crate) fn or_configured(self) -> Result<Self> {
        let path = crate::config::config_path();
        let agent = || -> Result<AgentSection> {
            let Some(text) = entangle_bin::config::read_config_text(&path)? else {
                return Ok(AgentSection::default());
            };
            Ok(toml::from_str::<entangle_bin::config::Config>(&text)?.agent)
        };
        let agent = agent().with_context(|| {
            format!(
                "reading the limits of agent sessions from {}",
                path.display()
            )
        })?;
        self.or(&agent)
    }

    /// Whether `agent run` would accept the limits in `[agent]`.
    pub(crate) fn check(config: &AgentSection) -> Result<()> {
        Self::default().or(config).map(drop)
    }

    fn or(self, config: &AgentSection) -> Result<Self> {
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
        let controllers = match &state {
            CgroupState::Off => Ok(None),
            CgroupState::Unavailable(reason) => Err(reason.as_str()),
            CgroupState::Ready(parent) => Ok(Some(parent.controllers())),
        };
        let (holds, missing) = self.describe(plan, memory_bytes, controllers, linux);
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
        if let Some(group) = &group {
            // Before the agent can change the terminal. The gateway's MCP
            // servers inherit this. They run in the background with pipes in
            // place of stdio, so for them it only means that writing to the
            // terminal itself does not stop them.
            group.ignore_sigttou();
        }
        Ok(group)
    }

    /// What holds in a session with `plan`, and what does not. `group` has the
    /// controllers of the control group if there is one, or the reason why
    /// there is none although one was asked for.
    fn describe(
        &self,
        plan: &AgentPlan,
        memory_bytes: Option<u64>,
        group: Result<Option<Controllers>, &str>,
        linux: bool,
    ) -> (Vec<String>, Vec<String>) {
        let (mut holds, mut missing) = (Vec::new(), Vec::new());
        if !linux {
            missing.push("limits of a session are enforced on Linux only".to_owned());
            return (holds, missing);
        }
        let grouped = matches!(group, Ok(Some(_)));
        let on = group.ok().flatten().unwrap_or_default();
        // The CLI counts the CPU time of a group and ends it. Without scopes the
        // agent can send this process any signal.
        let counted = grouped && plan.scopes;
        if let Err(reason) = group {
            missing.push(format!(
                "--sandbox-cgroup: this session has no control group: {reason}. See \
                 docs/agents.md, \"Limits of a session\""
            ));
        }
        if let Some(n) = self.cpu_secs {
            holds.push(if counted {
                format!("{n} s of CPU time for the agent and everything it starts")
            } else if grouped {
                format!("{n} s of CPU time for each process (a child starts at zero)")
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
            if counted {
                holds.push("every process of the session ends with it".to_owned());
            } else {
                missing.push(
                    "this kernel does not keep the agent from stopping or ending the process that \
                     counts the CPU time of the session and ends what is left of it (needs \
                     Landlock ABI 6)"
                        .to_owned(),
                );
            }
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

/// The control group of a running session. Dropping it ends every process in it.
#[derive(Debug)]
pub(crate) struct SessionGroup {
    // First: dropping it ends the thread, which has the group too.
    watch: Watch,
    group: Arc<InvocationGroup>,
}

impl SessionGroup {
    /// Watch over `group`, in which the process `agent` was started: end it when
    /// its CPU time is used up or the agent has ended.
    pub(crate) fn watch(
        group: Option<InvocationGroup>,
        agent: Option<u32>,
    ) -> Result<Option<Self>> {
        let Some(group) = group.map(Arc::new) else {
            return Ok(None);
        };
        let (counted, killed) = (group.clone(), group.clone());
        let exceeded = async move { counted.cpu_exceeded().await.map_err(|e| e.to_string()) };
        let watch = Watch::start(exceeded, watch::ended(agent), move || killed.kill())
            .context("starting the thread that watches the limits of the session")?;
        Ok(Some(Self { watch, group }))
    }

    /// End every process of the session. The text for the user if it was ended
    /// at its CPU time.
    pub(crate) fn end(&mut self) -> Option<String> {
        self.group.kill();
        self.watch.finish().map(|over| match over {
            Ok(()) => cpu_message(&self.group),
            Err(e) => format!("the agent session was ended: {e}"),
        })
    }

    /// The text for an agent that ended with `code` because it was killed at the
    /// CPU limit of its own process, which is the same number.
    pub(crate) fn killed_at_cpu_limit(&self, code: i32) -> Option<String> {
        (code == ENDED && self.group.cpu_used_up()).then(|| cpu_message(&self.group))
    }

    /// Remove the group. Returns what the user should know about its memory
    /// limit.
    pub(crate) async fn close(self) -> Option<String> {
        let Self { watch, group } = self;
        drop(watch);
        let killed = group.oom_kills();
        // The thread has ended, so this is the only one. Dropping it would do.
        if let Some(group) = Arc::into_inner(group) {
            group.close().await;
        }
        (killed > 0).then(|| {
            format!(
                "warning: the kernel ended {killed} process(es) of this session at its memory \
                 limit (--sandbox-max-memory-mb)"
            )
        })
    }
}

/// Wait until the session was ended at its CPU time. Never returns without a
/// group or a limit.
pub(crate) async fn cpu_used_up(group: Option<&mut SessionGroup>) {
    match group {
        Some(group) => group.watch.over().await,
        None => std::future::pending().await,
    }
}

fn cpu_message(group: &InvocationGroup) -> String {
    format!(
        "ENTANGLE-E0993: the agent session was ended: the agent and what it started used up \
         their {} s of CPU time (--sandbox-max-cpu-secs or [agent] max_cpu_time_secs)",
        group.limits().cpu_time_secs.unwrap_or_default()
    )
}

/// Without a group nobody knows how much CPU time the agent had used, so the
/// text for an agent that ended with `code` names the limit as a possible cause.
/// `None` where that cannot be the cause.
pub(crate) fn own_limit_note(
    limits: &SessionLimits,
    grouped: bool,
    engaged: &Engaged,
    code: i32,
) -> Option<String> {
    let seconds = limits.cpu_secs?;
    // `--no-sandbox` sets no limits.
    let set = matches!(engaged, Engaged::Plan { plan, .. } if plan.engages_anything());
    (code == ENDED && !grouped && set).then(|| {
        format!(
            "note: the agent exited with status {code}, as a process does that is ended with \
             SIGKILL. If it had used {seconds} s of CPU time, the cause is the limit of each \
             process (--sandbox-max-cpu-secs or [agent] max_cpu_time_secs)."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(nproc: bool) -> AgentPlan {
        plan_with(nproc, 7)
    }

    fn plan_with(nproc: bool, landlock_abi: u32) -> AgentPlan {
        let host = entangle_sandbox::HostSupport {
            platform: Platform::Linux,
            landlock_abi: Some(landlock_abi),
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
        let config = AgentSection {
            max_cpu_time_secs: Some(50),
            max_processes: Some(60),
            cgroup: true,
            ..AgentSection::default()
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
            .or(&AgentSection::default())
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
            let config = AgentSection {
                max_cpu_time_secs: Some(cpu),
                max_processes: Some(processes),
                ..AgentSection::default()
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
        let (holds, missing) = limits.describe(&plan(true), None, Ok(None), true);
        assert!(holds[0].contains("each process"), "{holds:?}");
        assert_eq!(holds[1], "9 processes and threads");
        assert!(missing.is_empty(), "{missing:?}");

        let (_, missing) = limits.describe(&plan(false), None, Ok(None), true);
        assert!(missing[0].contains("no effect"), "{missing:?}");

        let refused = Err("nobody delegated one");
        let (_, missing) = limits.describe(&plan(true), None, refused, true);
        assert!(missing[0].contains("nobody delegated one"), "{missing:?}");

        let (holds, missing) = limits.describe(&plan(false), None, Ok(None), false);
        assert!(holds.is_empty() && missing[0].contains("Linux only"));
    }

    /// Where the agent can send signals to this process, only what the kernel
    /// enforces is said to hold.
    #[test]
    fn a_limit_that_this_process_enforces_needs_signal_scoping() {
        let limits = SessionLimits {
            cpu_secs: Some(5),
            processes: Some(9),
            cgroup: true,
        };
        let on = Controllers {
            pids: true,
            memory: true,
            swap: true,
        };
        let memory = Some(64 << 20);
        let (holds, missing) = limits.describe(&plan_with(false, 6), memory, Ok(Some(on)), true);
        assert!(missing.is_empty(), "{missing:?}");
        assert_eq!(
            holds,
            [
                "5 s of CPU time for the agent and everything it starts",
                "9 processes and threads",
                "64 MiB of memory for the agent and everything it starts",
                "every process of the session ends with it",
            ]
        );
        let (holds, missing) = limits.describe(&plan_with(false, 5), memory, Ok(Some(on)), true);
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert!(missing[0].contains("Landlock ABI 6"), "{missing:?}");
        assert_eq!(
            holds,
            [
                "5 s of CPU time for each process (a child starts at zero)",
                "9 processes and threads",
                "64 MiB of memory for the agent and everything it starts",
            ]
        );
    }

    #[test]
    fn the_note_on_the_limit_of_one_process_needs_such_a_limit() {
        let limits = SessionLimits {
            cpu_secs: Some(5),
            ..SessionLimits::default()
        };
        let engaged = Engaged::Plan {
            plan: plan(true),
            writable: Vec::new(),
        };
        let note = own_limit_note(&limits, false, &engaged, ENDED).unwrap();
        assert!(
            note.contains("5 s") && note.contains("--sandbox-max-cpu-secs"),
            "{note}"
        );
        assert_eq!(own_limit_note(&limits, true, &engaged, ENDED), None);
        assert_eq!(own_limit_note(&limits, false, &engaged, 1), None);
        assert_eq!(
            own_limit_note(&limits, false, &Engaged::Disabled, ENDED),
            None
        );
        assert_eq!(
            own_limit_note(&SessionLimits::default(), false, &engaged, ENDED),
            None
        );
    }
}
