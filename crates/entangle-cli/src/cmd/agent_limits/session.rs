//! The control group of a session and its [`guard`], as `entangle agent run`
//! sees them.

use super::{guard, ENDED};
use anyhow::Result;
use entangle_sandbox::{InvocationGroup, SandboxError};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::process::{ChildStdin, ChildStdout};

/// How long the guard may take for an answer, and for its end. It needs a few
/// milliseconds, unless a process stays in the group.
const PATIENCE: Duration = Duration::from_secs(10);

/// This program, also if its file was replaced since it was started.
const THIS_PROGRAM: &str = "/proc/self/exe";

/// Why the guard ended the group: at the limit, or because of this error.
type Over = Result<(), String>;

/// The control group of a running session. Dropping it ends every process in it.
#[derive(Debug)]
pub(crate) struct SessionGroup {
    // First: the guard removes what is left when it ends.
    group: InvocationGroup,
    guard: Guard,
}

impl SessionGroup {
    /// Start the guard of `group`. An error means that nothing may be started
    /// in the group.
    pub(crate) async fn start(group: Option<InvocationGroup>) -> Result<Option<Self>> {
        let Some(group) = group else {
            return Ok(None);
        };
        let command = guard::command(Path::new(THIS_PROGRAM), &group);
        let guard = Guard::start(command)
            .await
            .map_err(|reason| SandboxError::Cgroup {
                step: "start the process that counts the CPU time and ends the group",
                source: std::io::Error::other(reason),
            })?;
        Ok(Some(Self { group, guard }))
    }

    /// The agent runs as process `pid`: when it ends, the group ends. If this
    /// program is suspended before the guard has the pid, what the agent leaves
    /// in the background goes on until this program is continued or ends.
    pub(crate) async fn agent_started(&mut self, pid: u32) {
        self.guard.tell(&pid.to_string()).await;
    }

    /// Wait until the guard ended the group before the session was over.
    pub(super) async fn over(&mut self) {
        self.guard.over().await;
        // The guard did it, unless it is gone.
        self.group.kill();
    }

    /// End every process of the session. The text for the user if it was ended
    /// at its CPU time or after an error.
    pub(crate) async fn end(&mut self) -> Option<String> {
        self.group.kill();
        self.guard.end().await.map(|over| match over {
            Ok(()) => cpu_message(&self.group),
            Err(e) => format!("the agent session was ended: {e}"),
        })
    }

    /// The text for an agent that ended with `code` because it was killed at the
    /// CPU limit of its own process, which is the same number.
    pub(crate) fn killed_at_cpu_limit(&self, code: i32) -> Option<String> {
        (code == ENDED && self.group.cpu_used_up()).then(|| cpu_message(&self.group))
    }

    /// Remove the group and wait for the end of the guard. Returns what the user
    /// should know about the memory limit.
    pub(crate) async fn close(self) -> Option<String> {
        let Self { group, mut guard } = self;
        let killed = group.oom_kills();
        group.close().await;
        guard.finish();
        (killed > 0).then(|| {
            format!(
                "warning: the kernel ended {killed} process(es) of this session at its memory \
                 limit (--sandbox-max-memory-mb)"
            )
        })
    }
}

fn cpu_message(group: &InvocationGroup) -> String {
    format!(
        "ENTANGLE-E0993: the agent session was ended: the agent and what it started used up \
         their {} s of CPU time (--sandbox-max-cpu-secs or [agent] max_cpu_time_secs)",
        group.limits().cpu_time_secs.unwrap_or_default()
    )
}

/// The process of [`guard`]. Dropping it waits for its end.
#[derive(Debug)]
struct Guard {
    process: Child,
    /// Its end is the end of the session for the guard. Close-on-exec, like
    /// every pipe of `std`, so that no other child keeps it open.
    input: Option<ChildStdin>,
    reports: Lines<BufReader<ChildStdout>>,
    over: Option<Over>,
}

impl Guard {
    /// Start `command` and wait until it counts. The error says why it does not.
    async fn start(mut command: Command) -> Result<Self, String> {
        let mut process = command
            .arg0("entangle")
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let input = process.stdin.take().map(ChildStdin::from_std);
        let output = process.stdout.take().map(ChildStdout::from_std);
        let (Some(Ok(input)), Some(Ok(output))) = (input, output) else {
            let _ = process.kill();
            let _ = process.wait();
            return Err("its pipes cannot be used".to_owned());
        };
        let mut guard = Self {
            process,
            input: Some(input),
            reports: BufReader::new(output).lines(),
            over: None,
        };
        let line = guard.answer().await?;
        if line == guard::READY {
            return Ok(guard);
        }
        Err(line.strip_prefix(guard::ERROR).unwrap_or(&line).to_owned())
    }

    /// The next line, which has to come soon.
    async fn answer(&mut self) -> Result<String, String> {
        tokio::time::timeout(PATIENCE, self.line())
            .await
            .unwrap_or_else(|_| {
                Err("the process that counts its CPU time does not answer".to_owned())
            })
    }

    async fn line(&mut self) -> Result<String, String> {
        match self.reports.next_line().await {
            Ok(Some(line)) => Ok(line),
            _ => Err("the process that counts its CPU time has ended".to_owned()),
        }
    }

    /// An error is not reported here: the answer will be missing.
    async fn tell(&mut self, line: &str) {
        if let Some(input) = &mut self.input {
            let _ = input.write_all(format!("{line}\n").as_bytes()).await;
        }
    }

    /// Wait for the report that the group was ended. [`end`](Self::end) has the
    /// reason. Dropping the future loses nothing.
    async fn over(&mut self) {
        if self.over.is_none() {
            let line = self.line().await;
            self.over = reason(line);
        }
    }

    /// The group was ended. The reason if the guard did it.
    async fn end(&mut self) -> Option<Over> {
        if self.over.is_none() {
            self.tell(guard::END).await;
            let line = self.answer().await;
            self.over = reason(line);
        }
        self.over.take()
    }

    /// Let the guard end, and wait for it.
    fn finish(&mut self) {
        self.input = None;
        let end = Instant::now() + PATIENCE;
        while let Ok(None) = self.process.try_wait() {
            if Instant::now() >= end {
                let _ = self.process.kill();
                let _ = self.process.wait();
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.finish();
    }
}

fn reason(line: Result<String, String>) -> Option<Over> {
    match line {
        Ok(line) if line == guard::ENDED => None,
        Ok(line) if line == guard::LIMIT => Some(Ok(())),
        Ok(line) => {
            let text = line.strip_prefix(guard::ERROR).unwrap_or(&line);
            Some(Err(text.to_owned()))
        }
        Err(e) => Some(Err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shell script in place of the guard.
    async fn guard(script: &str) -> Result<Guard, String> {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        Guard::start(command).await
    }

    #[tokio::test]
    async fn a_guard_that_does_not_count_is_an_error() {
        let e = guard("exit 0").await.unwrap_err();
        assert!(e.contains("has ended"), "{e}");
        let e = guard("echo error no such group").await.unwrap_err();
        assert_eq!(e, "no such group");
        let missing = Guard::start(Command::new("/nowhere/entangle")).await;
        assert!(missing.is_err());
    }

    #[tokio::test]
    async fn the_reason_of_the_guard_is_kept() {
        for (script, want) in [
            ("echo limit; read line", Ok(())),
            (
                "echo error unreadable; read line",
                Err("unreadable".to_owned()),
            ),
        ] {
            let mut guard = guard(&format!("echo ready; {script}")).await.unwrap();
            guard.over().await;
            assert_eq!(guard.end().await, Some(want.clone()));
            // Not waited for before.
            let mut guard = self::guard(&format!("echo ready; {script}")).await.unwrap();
            assert_eq!(guard.end().await, Some(want));
        }
    }

    #[tokio::test]
    async fn a_guard_that_ends_in_the_session_is_an_error() {
        let mut guard = guard("echo ready").await.unwrap();
        guard.over().await;
        let over = guard.end().await.unwrap().unwrap_err();
        assert!(over.contains("has ended"), "{over}");
    }

    /// It gets the lines, no variable of this process, and is not left behind.
    #[tokio::test]
    async fn an_ordinary_session_has_no_reason() {
        let script = "echo ready; read pid; read end; \
                      [ \"$pid $end\" = '12 end' ] && [ -z \"$HOME$CARGO\" ] && [ \"$PWD\" = / ] \
                      && echo ended; read line";
        let mut guard = guard(script).await.unwrap();
        guard.tell("12").await;
        let early = tokio::time::timeout(Duration::from_millis(50), guard.over());
        assert!(early.await.is_err());
        assert_eq!(guard.end().await, None);
        guard.finish();
        assert!(guard.process.try_wait().unwrap().unwrap().code().is_some());
    }
}
