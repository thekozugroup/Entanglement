//! The limits of `entangle agent run`, with a shell script as the agent.
#![cfg(target_os = "linux")]

use assert_cmd::Command;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

#[path = "../../../tests/support/cgroup.rs"]
mod cgroup;
#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;
#[path = "support/terminal.rs"]
mod terminal;
use cgroup::{eventually, processes, skip, Delegated};
use fake_exe::write_executable;
use terminal::Terminal;

/// Runs `./script` of the project.
const AGENT: &str = "#!/bin/sh\necho started > started\n. ./script\n";

struct Session {
    project: TempDir,
    home: TempDir,
}

impl Session {
    fn new(script: &str) -> Self {
        let dir = || tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let s = Self {
            project: dir(),
            home: dir(),
        };
        // Its own repository, so that this checkout is not the project.
        fs::create_dir(s.project.path().join(".git")).unwrap();
        fs::write(s.project.path().join("script"), script).unwrap();
        fs::write(s.project.path().join("mcp.json"), "{}").unwrap();
        write_executable(s.agent(), AGENT);
        s
    }

    fn agent(&self) -> PathBuf {
        self.project.path().join("agent.sh")
    }

    fn sessions(&self) -> PathBuf {
        self.home.path().join("sessions")
    }

    fn config(self, text: &str) -> Self {
        let dir = self.home.path().join(".entangle");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.toml"), text).unwrap();
        self
    }

    fn args(&self, options: &[&str]) -> Vec<String> {
        let mut args: Vec<String> = ["agent", "run", "claude-code", "--config"]
            .map(str::to_owned)
            .to_vec();
        args.push(self.project.path().join("mcp.json").display().to_string());
        args.push("--bin".into());
        args.push(self.agent().display().to_string());
        args.extend(options.iter().map(|o| (*o).to_owned()));
        args
    }

    fn set(&self, cmd: &mut Command) {
        cmd.current_dir(self.project.path())
            .env("HOME", self.home.path())
            .env("ENTANGLE_SESSIONS_DIR", self.sessions())
            .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE");
    }

    fn run(&self, options: &[&str]) -> Output {
        let mut cmd = Command::cargo_bin("entangle").unwrap();
        self.set(&mut cmd);
        self.outcome(cmd.args(self.args(options)))
    }

    /// The same, started as systemd starts a unit with `DelegateSubgroup=cli`
    /// whose own group is `unit`.
    fn run_in(&self, unit: &Delegated, options: &[&str]) -> Output {
        self.run_in_with(unit, options, &[])
    }

    fn run_in_with(&self, unit: &Delegated, options: &[&str], env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new("/bin/sh");
        self.set(&mut cmd);
        cmd.envs(env.iter().copied());
        cmd.arg("-c")
            .arg(unit.as_service("cli"))
            .arg("sh")
            .arg(assert_cmd::cargo::cargo_bin("entangle"))
            .args(self.args(options));
        self.outcome(&mut cmd)
    }

    fn outcome(&self, cmd: &mut Command) -> Output {
        let out = cmd.output().unwrap();
        Output {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            started: self.project.path().join("started").exists(),
        }
    }
}

#[derive(Debug)]
struct Output {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    started: bool,
}

/// The value of `ulimit -t` in the agent.
fn cpu_limit(session: &Session, options: &[&str]) -> String {
    let out = session.run(options);
    assert_eq!(out.code, Some(0), "{out:?}");
    out.stdout.trim().to_owned()
}

#[test]
fn the_option_wins_over_the_key_and_nothing_is_set_by_default() {
    let plain = Session::new("ulimit -t");
    let outside = std::process::Command::new("/bin/sh")
        .args(["-c", "ulimit -t"])
        .output()
        .unwrap();
    let outside = String::from_utf8(outside.stdout).unwrap();
    assert_eq!(cpu_limit(&plain, &[]), outside.trim());
    let option = ["--sandbox-max-cpu-secs", "40"];
    assert_eq!(cpu_limit(&plain, &option), "40");

    let session = Session::new("ulimit -t").config("[agent]\nmax_cpu_time_secs = 50\n");
    assert_eq!(cpu_limit(&session, &[]), "50");
    assert_eq!(cpu_limit(&session, &option), "40");
    let out = session.run(&[]);
    assert!(
        out.stderr
            .contains("limits: 50 s of CPU time for each process"),
        "{out:?}"
    );
}

#[test]
fn values_out_of_range_and_a_broken_file_stop_the_start() {
    let session = Session::new("true");
    for options in [
        ["--sandbox-max-cpu-secs", "0"],
        ["--sandbox-max-processes", "65537"],
    ] {
        let out = session.run(&options);
        assert_eq!(out.code, Some(2), "{out:?}");
    }
    for (config, text) in [
        ("[agent]\nmax_processes = 0\n", "ENTANGLE-E0990"),
        ("[agent\n", "config.toml"),
        ("[agent]\nmax_cpu_time_secs = \"5\"\n", "config.toml"),
        ("[agent]\nmax_cpu_secs = 5\n", "max_cpu_secs"),
        ("[agents]\nmax_processes = 5\n", "agents"),
    ] {
        for net in ["allowlist", "open"] {
            let out = Session::new("true").config(config).run(&["--net", net]);
            assert_ne!(out.code, Some(0), "{config}: {out:?}");
            assert!(
                !out.started && out.stderr.contains(text),
                "{config}: {out:?}"
            );
        }
    }
}

/// What the user asked for and does not get is said, and with
/// `--require-sandbox` the agent is not started.
#[test]
fn a_limit_that_cannot_be_enforced_is_named_or_refused() {
    let host = entangle_sandbox::probe();
    let full = entangle_sandbox::agent_plan(host, Default::default()).enforces_every_layer();
    let session = Session::new("true");
    // This test does not run in a unit with a subgroup.
    let unit = entangle_sandbox::cgroup::discover().parent().is_some();
    // The agent must not reach the process that ends the group.
    let scoped = host.landlock_abi.is_some_and(|abi| abi >= 6);
    let processes = ["--sandbox-max-processes", "50"];
    let limited = host.nproc_per_namespace;
    for (options, there, holds, text) in [
        (
            &["--sandbox-cgroup"][..],
            unit,
            unit && scoped,
            "no control group",
        ),
        (&processes[..], limited, limited, "has no effect"),
    ] {
        let out = session.run(options);
        assert_eq!(out.code, Some(0), "{out:?}");
        assert_eq!(out.stderr.contains(text), !there, "{out:?}");
        if !full {
            continue;
        }
        fs::remove_file(session.project.path().join("started")).unwrap();
        let out = session.run(&[options, &["--require-sandbox"]].concat());
        assert_eq!(out.started, holds, "{out:?}");
        assert_eq!(out.stderr.contains("ENTANGLE-E0680"), !holds, "{out:?}");
    }
    let out = session.run(&["--no-sandbox", "--sandbox-cgroup"]);
    assert!(
        out.stderr.contains("no effect with --no-sandbox"),
        "{out:?}"
    );
}

/// A mounted cgroup file system of this host.
fn cgroup_mount() -> Option<String> {
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let at = mounts
        .lines()
        .find(|l| l.contains(" - cgroup"))
        .and_then(|l| l.split(' ').nth(4))
        .map(str::to_owned);
    if at.is_none() {
        eprintln!("skipping: no cgroup file system is mounted");
    }
    at
}

/// The agent gets no path to the control groups, whether it uses one or not.
#[test]
fn no_grant_reaches_the_control_groups() {
    let Some(at) = cgroup_mount() else { return };
    let session = Session::new(&format!(
        "cat {at}/cgroup.procs > read 2>&1 && exit 0; exit 9"
    ));
    let link = session.home.path().join("link");
    std::os::unix::fs::symlink(&at, &link).unwrap();
    for path in [at.as_str(), "/sys", "/", link.to_str().unwrap()] {
        for flag in ["--sandbox-read", "--sandbox-write"] {
            let out = session.run(&[flag, path]);
            assert!(!out.started, "{flag} {path}: {out:?}");
            assert!(
                out.stderr.contains("ENTANGLE-E0682") && out.stderr.contains(flag),
                "{flag} {path}: {out:?}"
            );
        }
    }
    // A path that nobody typed is left out with a warning.
    let mut cmd = Command::cargo_bin("entangle").unwrap();
    session.set(&mut cmd);
    cmd.env("PATH", format!("/usr/bin:/bin:{at}"));
    let out = session.outcome(cmd.args(session.args(&[])));
    assert!(out.started, "{out:?}");
    assert!(
        out.stderr.contains("reaches the cgroup file system"),
        "{out:?}"
    );
    if entangle_sandbox::probe().landlock_abi.is_some() {
        assert_eq!(out.code, Some(9), "the agent read {at}: {out:?}");
    }
}

fn runs(pid: &Path) -> bool {
    fs::read_to_string(pid).is_ok_and(|pid| {
        fs::read_to_string(format!("/proc/{}/stat", pid.trim()))
            .is_ok_and(|stat| !stat.contains(") Z "))
    })
}

/// With a group the CPU time is the one of the agent and all it starts, and
/// nothing outlives the session.
#[test]
fn a_group_limits_and_ends_the_whole_session() {
    let Some(unit) = Delegated::new() else { return };
    // Each process stays below its own limit of a second at first.
    let session = Session::new(
        "setsid sleep 300 &\necho $! > background\n\
         (while :; do :; done) &\n(while :; do :; done) &\nwait\n",
    );
    let options = ["--sandbox-cgroup", "--sandbox-max-cpu-secs", "1"];
    let out = session.run_in(&unit, &options);
    assert_eq!(out.code, Some(137), "{out:?}");
    assert!(out.stderr.contains("ENTANGLE-E0993"), "{out:?}");
    // Said to hold only where the agent cannot send signals to the program.
    let scoped = entangle_sandbox::probe()
        .landlock_abi
        .is_some_and(|abi| abi >= 6);
    let whole = "1 s of CPU time for the agent and everything it starts";
    assert_eq!(out.stderr.contains(whole), scoped, "{out:?}");
    assert!(!runs(&session.project.path().join("background")), "{out:?}");
    assert_eq!(unit.groups(), ["cli"]);
    assert_eq!(fs::read_dir(session.sessions()).unwrap().count(), 0);

    // One process that uses the second alone is killed by the kernel.
    let session = Session::new("while :; do :; done");
    let out = session.run_in(&unit, &options);
    assert_eq!(out.code, Some(137), "{out:?}");
    assert!(out.stderr.contains("ENTANGLE-E0993"), "{out:?}");

    // An agent that ends by itself leaves nothing behind either.
    let session = Session::new("setsid sleep 300 &\necho $! > background\nexit 7\n");
    let out = session.run_in(&unit, &["--sandbox-cgroup"]);
    assert_eq!(out.code, Some(7), "{out:?}");
    let background = session.project.path().join("background");
    eventually("the background process is gone", || !runs(&background));
    assert_eq!(unit.groups(), ["cli"]);
}

impl Session {
    /// Start the session on `terminal`, which is its controlling terminal, in a
    /// unit as in `run_in`. `before` are the words before the command.
    fn start_on(
        &self,
        terminal: &Terminal,
        unit: &Delegated,
        before: &[&str],
        options: &[&str],
    ) -> std::process::Child {
        std::process::Command::new("setsid")
            .args(["--ctty", "/bin/sh", "-c", &unit.as_service("cli"), "sh"])
            .args(before)
            .arg(assert_cmd::cargo::cargo_bin("entangle"))
            .args(self.args(options))
            .current_dir(self.project.path())
            .env("HOME", self.home.path())
            .env("ENTANGLE_SESSIONS_DIR", self.sessions())
            .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE")
            .env_remove("RUST_LOG")
            // One blocked write is enough to stop the runtime.
            .env("TOKIO_WORKER_THREADS", "1")
            .stdin(terminal.side())
            .stdout(terminal.side())
            .stderr(terminal.side())
            .spawn()
            .unwrap()
    }

    /// An MCP server, so that `CALL_A_TOOL` writes a line to the log.
    fn with_server(self) -> Self {
        let servers = r#"{"mcpServers":{"s":{"command":"cat"}}}"#;
        fs::write(self.project.path().join("mcp.json"), servers).unwrap();
        self
    }

    fn file(&self, name: &str) -> PathBuf {
        self.project.path().join(name)
    }
}

/// The exit status, waiting for it.
fn code(child: &mut std::process::Child) -> Option<i32> {
    let mut status = None;
    eventually("the session ends", || {
        status = child.try_wait().unwrap();
        status.is_some()
    });
    status.unwrap().code()
}

const BACKGROUND: &str = "setsid sleep 300 &\necho $! > background\n";
/// Suspend the output of the terminal, as Ctrl-S does.
const SUSPEND: &str =
    "perl -MPOSIX -e 'tcflow(1, TCOOFF) or exit 1' || exit 99\necho > suspended\n";
/// Ask the gateway for the tools, which starts the server, and give it time to
/// do so. `$1` and `$2` are the arguments of the agent, `--mcp-config <file>`.
const CALL_A_TOOL: &str = r#"
url=$(sed -n 's/.*"url": *"\([^"]*\)".*/\1/p' "$2" | head -n 1)
perl -MIO::Socket::INET -e '
  my ($at, $path) = $ARGV[0] =~ m{^http://([^/]+)(/.*)$} or exit 3;
  my $gateway = IO::Socket::INET->new(PeerAddr => $at) or exit 4;
  my $body = q({"jsonrpc":"2.0","id":1,"method":"tools/list"});
  print $gateway "POST $path HTTP/1.1\r\nHost: $at\r\n",
    "Authorization: Bearer $ENV{ENTANGLE_SESSION_TOKEN}\r\n",
    "Content-Type: application/json\r\n",
    "Content-Length: ", length $body, "\r\n\r\n$body";
  sleep 3' "$url" || exit 98
echo > called
"#;
const LOG_LINE: &str = "starting downstream MCP server";
/// Use CPU time, each process less than its own limit, and never end.
const SPIN: &str = "(while :; do :; done) &\n(while :; do :; done) &\nexec sleep 300\n";

/// The end of the session does not wait for the terminal.
#[test]
fn nothing_is_left_when_the_output_is_suspended() {
    let Some(unit) = Delegated::new() else { return };
    let session = Session::new(&format!("{BACKGROUND}{SUSPEND}exit 1\n"));
    let terminal = Terminal::open();
    let mut child = session.start_on(&terminal, &unit, &[], &["--sandbox-cgroup"]);
    eventually("the output is suspended", || {
        session.file("suspended").exists()
    });
    eventually("the background process is gone", || {
        !runs(&session.file("background"))
    });
    // The note waits for the terminal, and nothing else does.
    let note = "the agent exited with status 1";
    eventually("the group is gone", || unit.groups() == ["cli"]);
    assert!(!terminal.text().contains(note), "{}", terminal.text());
    terminal.resume();
    assert_eq!(code(&mut child), Some(1), "{}", terminal.text());
    if entangle_sandbox::probe().landlock_abi.is_some() {
        eventually("the note", || terminal.text().contains(note));
    }
}

/// The CPU time is counted while a line of the log waits for the terminal.
#[test]
fn the_count_goes_on_while_the_output_is_suspended() {
    let Some(unit) = Delegated::new() else { return };
    let script = format!("{BACKGROUND}{SUSPEND}{CALL_A_TOOL}{SPIN}");
    let session = Session::new(&script).with_server();
    let terminal = Terminal::open();
    let options = ["--sandbox-cgroup", "--sandbox-max-cpu-secs", "1"];
    let mut child = session.start_on(&terminal, &unit, &[], &options);
    eventually("the gateway was asked", || session.file("called").exists());
    eventually("the background process is gone", || {
        !runs(&session.file("background"))
    });
    assert!(!terminal.text().contains(LOG_LINE), "{}", terminal.text());
    terminal.resume();
    assert_eq!(code(&mut child), Some(137), "{}", terminal.text());
    eventually("the reason", || terminal.text().contains("ENTANGLE-E0993"));
    let text = terminal.text();
    assert!(text.find(LOG_LINE) < text.find("ENTANGLE-E0993"), "{text}");
    assert!(text.contains(LOG_LINE), "{text}");
}

/// The CPU time is counted while this program writes from the background to a
/// terminal that stops such writers, and the agent does not inherit how.
#[test]
fn the_count_goes_on_in_the_background_of_the_terminal() {
    let Some(unit) = Delegated::new() else { return };
    let foreground = r#"grep SigIgn /proc/self/status > ignored
stty tostop || exit 99
exec perl -MPOSIX -e 'setpgid(0, 0) or die; $SIG{TTOU} = "IGNORE";
  tcsetpgrp(0, $$) or die; $SIG{TTOU} = "DEFAULT"; exec @ARGV' sh ./rest "$@"
"#;
    let session = Session::new(foreground).with_server();
    let rest = format!("{BACKGROUND}{CALL_A_TOOL}{SPIN}");
    fs::write(session.file("rest"), rest).unwrap();
    let terminal = Terminal::open();
    let options = ["--sandbox-cgroup", "--sandbox-max-cpu-secs", "1"];
    // As from an interactive shell, which has a process group for each job.
    let shell = ["/bin/sh", "-mc", "\"$@\"; exit $?", "sh"];
    let mut child = session.start_on(&terminal, &unit, &shell, &options);
    assert_eq!(code(&mut child), Some(137), "{}", terminal.text());
    eventually("the reason", || terminal.text().contains("ENTANGLE-E0993"));
    assert!(terminal.text().contains(LOG_LINE), "{}", terminal.text());
    assert!(!runs(&session.file("background")));
    let ignored = fs::read_to_string(session.file("ignored")).unwrap();
    let mask = ignored.trim().strip_prefix("SigIgn:").unwrap().trim();
    let sigttou = 1 << (22 - 1);
    assert_eq!(u64::from_str_radix(mask, 16).unwrap() & sigttou, 0);
}

/// Runs a command as an interactive shell does: in a process group of its own
/// in the foreground. It waits for the end of the command, not for a stop.
const JOB: [&str; 4] = [
    "perl",
    "-MPOSIX",
    "-e",
    r#"my @signals = qw(INT QUIT TSTP TTIN TTOU);
$SIG{$_} = "IGNORE" for @signals;
my $pid = fork // die;
if (!$pid) {
  setpgid(0, 0) or die; tcsetpgrp(0, $$) or die;
  $SIG{$_} = "DEFAULT" for @signals;
  exec @ARGV or die;
}
waitpid $pid, 0;
exit($? & 127 ? 128 + ($? & 127) : $? >> 8);"#,
];
/// The program that started the agent.
const PARENT: &str = "echo $PPID > parent.new; mv parent.new parent\n";

impl Session {
    fn start_job(
        &self,
        terminal: &Terminal,
        unit: &Delegated,
        options: &[&str],
    ) -> std::process::Child {
        let options = [&["--sandbox-cgroup"], options].concat();
        self.start_on(terminal, unit, &JOB, &options)
    }

    fn signal_parent(&self, signal: &str) {
        let pid = fs::read_to_string(self.file("parent")).unwrap();
        let sent = std::process::Command::new("kill")
            .args([signal, pid.trim()])
            .status();
        assert!(sent.unwrap().success());
    }

    fn parent_is_stopped(&self) -> bool {
        let pid = fs::read_to_string(self.file("parent")).unwrap();
        let stat = fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
        stat.is_ok_and(|stat| stat.contains(") T "))
    }
}

/// No process, no group, and no guard.
fn nothing_is_left(session: &Session, unit: &Delegated) {
    eventually("the background process is gone", || {
        !runs(&session.file("background"))
    });
    eventually("the group is gone", || unit.groups() == ["cli"]);
    eventually("every other process is gone", || {
        processes(&unit.dir.join("cli")).is_empty()
    });
}

/// The session was stopped when its CPU time was used up: it has ended before
/// it goes on, and says why afterwards.
fn ended_while_stopped(
    session: &Session,
    unit: &Delegated,
    terminal: &Terminal,
    child: &mut std::process::Child,
) {
    eventually("the background process is gone", || {
        !runs(&session.file("background"))
    });
    assert!(session.parent_is_stopped(), "{}", terminal.text());
    session.signal_parent("-CONT");
    assert_eq!(code(child), Some(137), "{}", terminal.text());
    eventually("the reason", || terminal.text().contains("ENTANGLE-E0993"));
    nothing_is_left(session, unit);
}

const ONE_SECOND: [&str; 2] = ["--sandbox-max-cpu-secs", "1"];

/// A process that reads the terminal from the background stops its process
/// group, in which this program is.
#[test]
fn the_count_goes_on_after_a_read_in_the_background() {
    let Some(unit) = Delegated::new() else { return };
    let read = r#"(sleep 0.3; cat < /dev/tty) &
exec perl -MPOSIX -e 'setpgid(0, 0) or die; $SIG{TTOU} = "IGNORE";
  tcsetpgrp(0, $$) or die; $SIG{TTOU} = "DEFAULT"; exec @ARGV' sh ./rest
"#;
    let session = Session::new(&format!("{PARENT}{read}"));
    // Nothing is counted before the stop.
    let rest = format!("{BACKGROUND}while ! [ -e stopped ]; do sleep 0.05; done\n{SPIN}");
    fs::write(session.file("rest"), rest).unwrap();
    let terminal = Terminal::open();
    let mut child = session.start_job(&terminal, &unit, &ONE_SECOND);
    eventually("the agent runs", || session.file("background").exists());
    eventually("the program is stopped", || session.parent_is_stopped());
    fs::write(session.file("stopped"), "").unwrap();
    ended_while_stopped(&session, &unit, &terminal, &mut child);
}

/// Ctrl-Z, which a process of the session ignores.
#[test]
fn the_count_goes_on_after_ctrl_z() {
    let Some(unit) = Delegated::new() else { return };
    let wait = "while ! [ -e stopped ]; do sleep 0.05; done\n";
    let session = Session::new(&format!(
        "trap '' TSTP\n{PARENT}{BACKGROUND}echo > ready\n{wait}{SPIN}"
    ));
    let terminal = Terminal::open();
    let mut child = session.start_job(&terminal, &unit, &ONE_SECOND);
    eventually("the agent runs", || session.file("ready").exists());
    terminal.press("\x1a");
    eventually("the program is stopped", || session.parent_is_stopped());
    fs::write(session.file("stopped"), "").unwrap();
    ended_while_stopped(&session, &unit, &terminal, &mut child);
}

/// The process that counts the CPU time of the only session in `unit`.
fn guard_of(unit: &Delegated) -> String {
    running_guard(unit).expect("a guard")
}

fn running_guard(unit: &Delegated) -> Option<String> {
    processes(&unit.dir.join("cli")).into_iter().find(|pid| {
        fs::read_to_string(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|line| line.contains("agent-session-guard"))
    })
}

/// Until the guard has a session of its own, Ctrl-C ends it as well. That is the
/// end of the session and not an error of its group.
#[test]
fn ctrl_c_while_the_guard_starts_is_not_an_error() {
    let Some(unit) = Delegated::new() else { return };
    let session = Session::new("exit 3\n");
    for _ in 0..8 {
        let terminal = Terminal::open();
        let mut child = session.start_job(&terminal, &unit, &[]);
        // Without a pause: the start of the guard takes only a moment.
        while running_guard(&unit).is_none() && child.try_wait().unwrap().is_none() {}
        terminal.press("\x03");
        let code = code(&mut child);
        let text = terminal.text();
        // 3 if it came after the end of the agent.
        assert!(matches!(code, Some(3 | 130)), "{code:?}: {text}");
        assert!(!text.contains("ENTANGLE-E0969"), "{text}");
        eventually("the group is gone", || unit.groups() == ["cli"]);
    }
}

/// Without its guard a session does not go on.
#[test]
fn the_session_ends_when_its_guard_is_killed() {
    let Some(unit) = Delegated::new() else { return };
    let session = Session::new(&format!("{BACKGROUND}echo > ready\nsleep 300\n"));
    let terminal = Terminal::open();
    let mut child = session.start_job(&terminal, &unit, &[]);
    eventually("the agent runs", || session.file("ready").exists());
    let guard = guard_of(&unit);
    // It leads a session of its own, which has no terminal.
    let stat = fs::read_to_string(format!("/proc/{guard}/stat")).unwrap();
    let fields: Vec<_> = stat.rsplit(") ").next().unwrap().split(' ').collect();
    assert_eq!(fields[3..5], [guard.as_str(), "0"], "{stat}");
    let sent = std::process::Command::new("kill")
        .args(["-KILL", &guard])
        .status();
    assert!(sent.unwrap().success());
    assert_eq!(code(&mut child), Some(137), "{}", terminal.text());
    eventually("the reason", || {
        let reason = "the process that counts its CPU time has ended";
        terminal.text().contains(reason)
    });
    nothing_is_left(&session, &unit);
}

impl Session {
    /// The words before a command that run it without the rights of root, as the
    /// owner of the session's files and of `unit`. Between the processes of root
    /// the kernel refuses some calls by itself, because the agent has no
    /// capabilities and the program that started it has.
    /// `None` if another user cannot reach the program: as root the test would
    /// prove nothing.
    fn another_user(&self, unit: &Delegated) -> Option<Vec<String>> {
        const ID: &str = "65534";
        if !rustix::process::geteuid().is_root() {
            return Some(Vec::new());
        }
        let words = ["setpriv", "--reuid", ID, "--regid", ID, "--clear-groups"];
        let words = words.map(str::to_owned).to_vec();
        let reached = std::process::Command::new(&words[0])
            .args(&words[1..])
            .args([Path::new("test"), Path::new("-x")])
            .arg(assert_cmd::cargo::cargo_bin("entangle"))
            .status();
        if !reached.unwrap().success() {
            skip("another user cannot reach the program");
            return None;
        }
        // Makes the group for the program.
        unit.as_service("cli");
        let owned = std::process::Command::new("chown")
            .args(["-R", &format!("{ID}:{ID}")])
            .args([self.project.path(), self.home.path(), &unit.dir])
            .status();
        assert!(owned.unwrap().success());
        Some(words)
    }
}

/// The agent can change the scheduling of itself, and not that of the programs
/// that enforce its limits.
#[test]
fn the_agent_cannot_change_the_scheduling_of_this_program() {
    let Some(unit) = Delegated::new() else { return };
    // The mask is the one that every process here has.
    let session = Session::new(
        "export LC_ALL=C\nmask=$(taskset -p $$ | sed 's/.*: //')\n\
         renice -n 19 -p $PPID 2> renice; echo $? >> renice\n\
         taskset -p $mask $PPID 2> taskset; echo $? >> taskset\n\
         nice -n 5 true && taskset $mask true && echo > itself\n",
    );
    let Some(user) = session.another_user(&unit) else {
        return;
    };
    let terminal = Terminal::open();
    let before: Vec<_> = user.iter().map(String::as_str).collect();
    let mut child = session.start_on(&terminal, &unit, &before, &["--sandbox-cgroup"]);
    assert_eq!(code(&mut child), Some(0), "{}", terminal.text());
    let refused = ["renice", "taskset"].map(|name| {
        let text = fs::read_to_string(session.file(name)).unwrap_or_default();
        (
            text.contains("Operation not permitted") && text.ends_with("\n1\n"),
            text,
        )
    });
    assert!(refused.iter().all(|(refused, _)| *refused), "{refused:?}");
    assert!(session.file("itself").exists(), "{}", terminal.text());
    nothing_is_left(&session, &unit);
}

/// The guard takes the end of its input for the end of the session, so no other
/// child of the program may have the other end.
#[test]
fn the_pipes_of_the_guard_are_closed_in_every_other_child() {
    let Some(unit) = Delegated::new() else { return };
    let session = Session::new(&format!("{PARENT}{BACKGROUND}echo > ready\nread line\n"));
    let terminal = Terminal::open();
    let mut child = session.start_job(&terminal, &unit, &[]);
    eventually("the agent runs", || session.file("ready").exists());
    let guard = guard_of(&unit);
    let environment = fs::read(format!("/proc/{guard}/environ")).unwrap();
    assert!(environment.is_empty(), "{environment:?}");
    let pipe = |fd: &str| fs::read_link(format!("/proc/{guard}/fd/{fd}")).unwrap();
    let pipes = [pipe("0"), pipe("1")];
    let parent = fs::read_to_string(session.file("parent")).unwrap();
    let parent = format!("/proc/{}", parent.trim());
    let mut found = 0;
    for entry in fs::read_dir(format!("{parent}/fd")).unwrap().flatten() {
        if !fs::read_link(entry.path()).is_ok_and(|to| pipes.contains(&to)) {
            continue;
        }
        found += 1;
        let fd = entry.file_name().into_string().unwrap();
        let info = fs::read_to_string(format!("{parent}/fdinfo/{fd}")).unwrap();
        let flags = info.lines().find_map(|l| l.strip_prefix("flags:")).unwrap();
        let flags = u32::from_str_radix(flags.trim(), 8).unwrap();
        assert_ne!(flags & 0o2_000_000, 0, "O_CLOEXEC: {info}");
    }
    assert_eq!(found, 2, "one end of each pipe");
    terminal.press("\n");
    assert_eq!(code(&mut child), Some(0), "{}", terminal.text());
    nothing_is_left(&session, &unit);
}

/// The quit character ends this program without a cleanup.
#[test]
fn nothing_is_left_after_the_quit_character() {
    let Some(unit) = Delegated::new() else { return };
    let session = Session::new(&format!("{BACKGROUND}echo > ready\nsleep 300\n"));
    let terminal = Terminal::open();
    let mut child = session.start_job(&terminal, &unit, &[]);
    eventually("the agent runs", || session.file("ready").exists());
    assert!(runs(&session.file("background")));
    terminal.press("\x1c");
    assert_eq!(code(&mut child), Some(128 + 3), "{}", terminal.text());
    nothing_is_left(&session, &unit);
}

#[test]
fn nothing_is_left_after_sigkill() {
    let Some(unit) = Delegated::new() else { return };
    let session = Session::new(&format!("{PARENT}{BACKGROUND}echo > ready\nsleep 300\n"));
    let terminal = Terminal::open();
    let mut child = session.start_job(&terminal, &unit, &[]);
    eventually("the agent runs", || session.file("ready").exists());
    session.signal_parent("-KILL");
    assert_eq!(code(&mut child), Some(128 + 9), "{}", terminal.text());
    nothing_is_left(&session, &unit);
}

/// Without a group the kernel ends the process at its limit, and the note names
/// that limit as a possible cause.
#[test]
fn the_end_at_the_limit_of_one_process_is_explained() {
    let options = ["--sandbox-max-cpu-secs", "1"];
    let note = "If it had used 1 s of CPU time";
    let out = Session::new("while :; do :; done").run(&options);
    assert_eq!(out.code, Some(137), "{out:?}");
    assert!(out.stderr.contains(note), "{out:?}");
    assert!(!out.stderr.contains("--sandbox-write"), "{out:?}");

    // `--no-sandbox` sets no limit.
    let out = Session::new("exit 137").run(&[&options[..], &["--no-sandbox"]].concat());
    assert_eq!(out.code, Some(137), "{out:?}");
    assert!(!out.stderr.contains(note), "{out:?}");
}

/// A limit that only this program enforces is not said to hold where the agent
/// can send signals to it.
#[test]
fn a_limit_that_the_agent_can_switch_off_is_named_or_refused() {
    let Some(unit) = Delegated::new() else { return };
    let host = entangle_sandbox::probe();
    let full = entangle_sandbox::agent_plan(host, Default::default()).enforces_every_layer();
    if !full {
        eprintln!("skipping: this host has not every layer of the agent sandbox");
        return;
    }
    let options = ["--sandbox-cgroup", "--sandbox-max-cpu-secs", "100"];
    let strict = [&options[..], &["--require-sandbox"]].concat();
    let warning = "does not keep the agent from stopping or ending the process";
    let whole = "for the agent and everything it starts";
    let session = Session::new("true");
    let older = [("ENTANGLE_AGENT_SANDBOX_PROBE", "no-scopes")];
    let out = session.run_in_with(&unit, &options, &older);
    assert_eq!(out.code, Some(0), "{out:?}");
    assert!(out.stderr.contains(warning), "{out:?}");
    assert!(!out.stderr.contains(whole), "{out:?}");
    fs::remove_file(session.project.path().join("started")).unwrap();
    let out = session.run_in_with(&unit, &strict, &older);
    assert!(
        !out.started && out.stderr.contains("ENTANGLE-E0680") && out.stderr.contains(warning),
        "{out:?}"
    );
    if host.landlock_abi.is_some_and(|abi| abi >= 6) {
        let out = session.run_in(&unit, &strict);
        assert_eq!(out.code, Some(0), "{out:?}");
        assert!(!out.stderr.contains(warning), "{out:?}");
        assert!(out.stderr.contains(whole), "{out:?}");
    } else {
        eprintln!("skipping the second part: Landlock ABI below 6");
    }
}

/// Without a file sandbox the agent can write to the files of its group.
#[test]
fn limits_that_the_agent_can_lift_are_named() {
    let Some(unit) = Delegated::new() else { return };
    let session = Session::new("true");
    let options = ["--sandbox-cgroup", "--sandbox-max-cpu-secs", "100"];
    let warning = "the agent can lift the limits of its control group";
    let probe = ("ENTANGLE_AGENT_SANDBOX_PROBE", "no-landlock");
    let out = session.run_in_with(&unit, &options, &[probe]);
    assert_eq!(out.code, Some(0), "{out:?}");
    assert!(out.stderr.contains(warning), "{out:?}");
    if entangle_sandbox::probe().landlock_abi.is_some() {
        let out = session.run_in(&unit, &options);
        assert_eq!(out.code, Some(0), "{out:?}");
        assert!(!out.stderr.contains(warning), "{out:?}");
    }
}

/// The mounts of the host, some with unusual names and places, in a mount
/// namespace of this test.
#[test]
fn every_control_group_mount_of_the_host_counts() {
    if entangle_sandbox::probe().landlock_abi.is_none() {
        eprintln!("skipping: no Landlock");
        return;
    }
    let session = Session::new("true");
    let places = TempDir::new_in("/tmp").unwrap();
    let place = |name: &[u8]| {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = places.path().join(std::ffi::OsStr::from_bytes(name));
        fs::create_dir(&dir).unwrap();
        dir
    };
    let (other, groups) = (place(b"other-\xff"), place(b"groups"));
    let run = |mount: &str, options: &[&str]| {
        let mut cmd = Command::new("unshare");
        session.set(&mut cmd);
        cmd.args(["--mount", "sh", "-c"])
            .arg(format!("{mount} || exit 99; shift 2; exec \"$@\""))
            .arg("sh")
            .args([&other, &groups])
            .arg(assert_cmd::cargo::cargo_bin("entangle"))
            .args(session.args(options));
        session.outcome(&mut cmd)
    };
    // The name of one mount does not hide another.
    let out = run("mount -t tmpfs none \"$1\"", &[]);
    if out.code == Some(99) || out.stderr.contains("unshare") {
        eprintln!("skipping: nothing can be mounted here: {out:?}");
        return;
    }
    assert!(out.started && out.code == Some(0), "{out:?}");
    fs::remove_file(session.project.path().join("started")).unwrap();
    if let Some(at) = cgroup_mount() {
        let out = run("mount -t tmpfs none \"$1\"", &["--sandbox-write", &at]);
        assert!(
            !out.started && out.stderr.contains("ENTANGLE-E0682"),
            "{out:?}"
        );
    }
    // A mount in a directory that every agent can write.
    let out = run("mount -t cgroup2 none \"$2\"", &[]);
    if out.code == Some(99) {
        eprintln!("skipping: cgroup v2 cannot be mounted: {out:?}");
        return;
    }
    assert!(!out.started, "{out:?}");
    assert!(
        out.stderr
            .contains("ENTANGLE-E0682: agent sandbox path /tmp:"),
        "{out:?}"
    );
}
