//! The guard: a process that counts the CPU time of a session's control group
//! and ends the group.
//!
//! It is this program, started again by `entangle agent run`. That program
//! shares a terminal with the agent, so a signal of the terminal can stop or end
//! it, and a write to the terminal can block it. The guard has a session of its
//! own and so no terminal, and it handles every signal that a terminal or a
//! service manager sends. For it the session lasts until its stdin ends, which
//! also happens when `entangle agent run` is killed.
//!
//! # Lines
//! On stdout: `ready` when the count begins, and later one line that says why
//! the group was ended: `limit`, `error <text>`, or `ended` in answer to `end`.
//! If it cannot begin, `error <text>` is the only line. On stdin: the process id
//! of the agent, and `end`.

use anyhow::Context as _;
use entangle_sandbox::InvocationGroup;
use rustix::process::{pidfd_open, setsid, Pid, PidfdFlags};
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;
use std::process::{Command, ExitCode};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, BufReader, Interest};
use tokio::net::unix::pipe;
use tokio::signal::unix::{signal, SignalKind};

/// The first argument of a guard. The others are the directory of the group and,
/// if there is a limit, the CPU time in seconds.
const ARGUMENT: &str = "agent-session-guard";

pub(super) const READY: &str = "ready";
pub(super) const LIMIT: &str = "limit";
pub(super) const ENDED: &str = "ended";
pub(super) const ERROR: &str = "error ";
pub(super) const END: &str = "end";

/// The file system type of cgroup v2, from `linux/magic.h`.
const CGROUP2_SUPER_MAGIC: rustix::fs::FsWord = 0x6367_7270;

/// How often it tries to remove the group. Each time takes half a second at most.
const REMOVE_TRIES: u32 = 10;

/// The command that runs `program` as the guard of `group`.
pub(super) fn command(program: &Path, group: &InvocationGroup) -> Command {
    let mut command = Command::new(program);
    command.arg(ARGUMENT).arg(group.dir());
    if let Some(secs) = group.limits().cpu_time_secs {
        command.arg(secs.to_string());
    }
    command
}

/// Do the work of a guard if this process was started as one.
pub(crate) fn run_if_asked() -> Option<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != ARGUMENT {
        return None;
    }
    Some(match run(args.collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            say(&mut std::io::stdout(), &error(&e));
            ExitCode::FAILURE
        }
    })
}

/// The report of an error, in one line.
fn error(e: &anyhow::Error) -> String {
    format!("{ERROR}{e:#}").replace(['\r', '\n'], " ")
}

/// Nobody reads it if the session is gone, so an error does not matter.
fn say(output: &mut impl Write, line: &str) {
    let _ = output.write_all(format!("{line}\n").as_bytes());
    let _ = output.flush();
}

fn run(args: Vec<OsString>) -> anyhow::Result<()> {
    let (dir, limit) = match &args[..] {
        [dir] => (dir, None),
        [dir, secs] => (dir, Some(seconds(secs)?)),
        _ => anyhow::bail!("wrong number of arguments"),
    };
    let dir = Path::new(dir);
    // It writes to files in the directory and removes those below it.
    let kind = rustix::fs::statfs(dir).with_context(|| dir.display().to_string())?;
    anyhow::ensure!(
        kind.f_type == CGROUP2_SUPER_MAGIC,
        "{} is not a control group (cgroup v2)",
        dir.display()
    );
    // Before `ready`, and so before the agent runs: from here on no signal of
    // the terminal is sent to this process.
    setsid().context("no session of its own")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            handle_signals()?;
            let input = std::io::stdin().as_fd().try_clone_to_owned()?;
            let input = pipe::Receiver::from_owned_fd(input)?;
            let group = InvocationGroup::open(dir, limit)?;
            serve(&group, input, &mut std::io::stdout()).await;
            group.close().await;
            for _ in 0..REMOVE_TRIES {
                // Usually it is gone here.
                let Ok(group) = InvocationGroup::open(dir, None) else {
                    break;
                };
                group.close().await;
            }
            Ok(())
        })
}

fn seconds(text: &OsStr) -> anyhow::Result<u64> {
    let secs = text.to_str().and_then(|t| t.parse().ok());
    secs.ok_or_else(|| anyhow::anyhow!("the CPU time is not a number"))
}

/// Take over the signals that would end or stop this process. The handlers stay
/// although nothing waits for the signals. `SIGPIPE` is ignored by `std`.
fn handle_signals() -> std::io::Result<()> {
    use rustix::process::Signal;
    for number in [
        Signal::HUP,
        Signal::INT,
        Signal::QUIT,
        Signal::TERM,
        Signal::TSTP,
        Signal::TTIN,
        Signal::TTOU,
    ] {
        drop(signal(SignalKind::from_raw(number.as_raw()))?);
    }
    Ok(())
}

/// Count and wait until the input ends. The group is ended then, and before
/// that at the first of: the limit, an error, `end`, the end of the agent.
async fn serve(group: &InvocationGroup, input: impl AsyncRead + Unpin, output: &mut impl Write) {
    let mut lines = BufReader::new(input).lines();
    let counted = group.cpu_exceeded();
    tokio::pin!(counted);
    let mut agent = None;
    say(output, READY);
    let report = loop {
        tokio::select! {
            over = &mut counted => break match over {
                Ok(()) => LIMIT.to_owned(),
                Err(e) => error(&e.into()),
            },
            () = exited(agent.as_ref()) => {
                group.kill();
                // What the group has used still counts.
                agent = None;
            }
            line = lines.next_line() => match line {
                Ok(Some(line)) if line != END => match open_process(&line) {
                    Ok(Some(process)) => agent = Some(process),
                    // Its status was taken, so it has ended.
                    Ok(None) => group.kill(),
                    Err(e) => break error(&e.context("the agent cannot be watched")),
                },
                _ => break ENDED.to_owned(),
            },
        }
    };
    // First of all.
    group.kill();
    say(output, &report);
    while let Ok(Some(_)) = lines.next_line().await {}
}

/// The process with the id in `line`, or `None` if there is none.
fn open_process(line: &str) -> anyhow::Result<Option<AsyncFd<OwnedFd>>> {
    let pid = line.parse().ok().and_then(Pid::from_raw);
    let pid = pid.ok_or_else(|| anyhow::anyhow!("not a process id"))?;
    match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => {
            // SAFETY: `OwnedFd` owns an open descriptor, and nothing replaces or
            // closes it while the `AsyncFd` has it.
            let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE)? };
            Ok(Some(fd))
        }
        Err(rustix::io::Errno::SRCH) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Wait until the process has ended. Its status stays for whoever started it.
async fn exited(process: Option<&AsyncFd<OwnedFd>>) {
    match process {
        // An error only says that it cannot be waited for. The program that
        // started the agent ends the group too.
        Some(process) if process.readable().await.is_ok() => {}
        _ => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncWriteExt as _, DuplexStream};

    /// Plain files in place of a control group. `cgroup.kill` gets a `1` when
    /// the group is ended.
    struct Fake(tempfile::TempDir);

    impl Fake {
        fn new() -> Self {
            let fake = Self(tempfile::tempdir().unwrap());
            std::fs::write(fake.0.path().join("cgroup.kill"), "").unwrap();
            fake.used("usage_usec 0\n");
            fake
        }

        fn used(&self, text: &str) {
            std::fs::write(self.0.path().join("cpu.stat"), text).unwrap();
        }

        fn killed(&self) -> bool {
            std::fs::read(self.0.path().join("cgroup.kill")).unwrap() == b"1"
        }

        /// A guard of it with a limit of 5 s.
        fn guard(&self) -> Guard {
            let group = InvocationGroup::open(self.0.path(), Some(5)).unwrap();
            let (input, other) = tokio::io::duplex(64);
            let output = Output::default();
            let mut writer = output.clone();
            let task = tokio::spawn(async move {
                serve(&group, other, &mut writer).await;
            });
            Guard {
                input,
                output,
                task,
            }
        }
    }

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Write for Output {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Guard {
        input: DuplexStream,
        output: Output,
        task: tokio::task::JoinHandle<()>,
    }

    impl Guard {
        fn text(&self) -> String {
            String::from_utf8(self.output.0.lock().unwrap().clone()).unwrap()
        }

        async fn says(&self, text: &str) {
            eventually(text, || self.text() == text).await;
        }

        /// It waits for the end of its input, and then it ends.
        async fn close(self) -> String {
            assert!(!self.task.is_finished());
            drop(self.input);
            self.task.await.unwrap();
            let text = self.output.0.lock().unwrap().clone();
            String::from_utf8(text).unwrap()
        }
    }

    async fn eventually(what: &str, done: impl Fn() -> bool) {
        let wait = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let in_time = tokio::time::timeout(Duration::from_secs(60), wait).await;
        assert!(in_time.is_ok(), "not in time: {what}");
    }

    #[tokio::test]
    async fn it_says_when_it_counts_and_when_the_time_is_used_up() {
        let fake = Fake::new();
        let guard = fake.guard();
        guard.says("ready\n").await;
        assert!(!fake.killed());
        fake.used("usage_usec 5000000\n");
        guard.says("ready\nlimit\n").await;
        assert!(fake.killed());
        assert_eq!(guard.close().await, "ready\nlimit\n");
    }

    #[tokio::test]
    async fn the_end_of_the_input_ends_the_group() {
        let fake = Fake::new();
        let guard = fake.guard();
        guard.says("ready\n").await;
        assert!(!fake.killed());
        guard.close().await;
        assert!(fake.killed());

        let fake = Fake::new();
        let mut guard = fake.guard();
        guard.input.write_all(b"end\n").await.unwrap();
        guard.says("ready\nended\n").await;
        assert!(fake.killed());
        assert_eq!(guard.close().await, "ready\nended\n");
    }

    #[tokio::test]
    async fn a_count_that_cannot_be_read_ends_the_group() {
        let fake = Fake::new();
        let guard = fake.guard();
        guard.says("ready\n").await;
        fake.used("");
        eventually("an error", || guard.text().contains("\nerror ")).await;
        assert!(fake.killed());
        let text = guard.close().await;
        assert!(text.contains("no usage_usec"), "{text}");
        assert_eq!(text.lines().count(), 2, "{text}");
    }

    /// The agent stays a zombie, so that its status is left.
    #[tokio::test]
    async fn the_end_of_the_agent_ends_the_group() {
        let mut agent = Command::new("/bin/sh")
            .args(["-c", "read line; exit 7"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = format!("{}\n", agent.id());
        let fake = Fake::new();
        let mut guard = fake.guard();
        guard.input.write_all(pid.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!fake.killed(), "it still runs");
        drop(agent.stdin.take());
        eventually("the group is ended", || fake.killed()).await;
        assert_eq!(agent.wait().unwrap().code(), Some(7));
        assert_eq!(guard.close().await, "ready\nended\n");

        // Its status was taken before the guard looked.
        let fake = Fake::new();
        let mut guard = fake.guard();
        guard.input.write_all(pid.as_bytes()).await.unwrap();
        eventually("the group is ended", || fake.killed()).await;
        guard.close().await;
    }

    /// Files with the names of a control group are not enough.
    #[test]
    fn an_ordinary_directory_is_refused_and_left_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let kill = dir.path().join("cgroup.kill");
        let below = dir.path().join("sub/a");
        std::fs::write(&kill, "keep").unwrap();
        std::fs::write(dir.path().join("cpu.stat"), "usage_usec 0\n").unwrap();
        std::fs::create_dir_all(&below).unwrap();
        for limit in [&[][..], &["5"]] {
            let mut args = vec![dir.path().as_os_str().to_owned()];
            args.extend(limit.iter().map(OsString::from));
            let e = run(args).unwrap_err().to_string();
            assert!(e.contains("is not a control group"), "{e}");
        }
        assert_eq!(std::fs::read(&kill).unwrap(), b"keep");
        assert!(below.is_dir());
        let e = run(vec!["/nowhere/group".into()]).unwrap_err();
        assert!(e.to_string().contains("/nowhere/group"), "{e:#}");
    }

    #[test]
    fn a_wrong_command_line_is_an_error() {
        for args in [&[][..], &["/x", "many"], &["/x", "1", "2"]] {
            assert!(run(args.iter().map(OsString::from).collect()).is_err());
        }
    }
}
