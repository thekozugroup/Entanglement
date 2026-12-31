//! `entangle agent run` starts the agent inside the OS sandbox (spec §8.2):
//! a fake agent (a shell script via `--bin`) tries to write inside and
//! outside the project directory.
//!
//! Directories live under `CARGO_TARGET_TMPDIR`, not the system temporary
//! directory: `/tmp` is on the agent's allowlist, so a file there would not
//! be "outside".
#![cfg(target_os = "linux")]

use assert_cmd::Command;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;
use fake_exe::write_executable;

/// A `--config` file without servers. The file has to exist.
fn no_servers(dir: &Path) -> PathBuf {
    let path = dir.join("no-servers.json");
    std::fs::write(&path, "{}").unwrap();
    path
}

fn entangle() -> Command {
    Command::cargo_bin("entangle").unwrap()
}

fn dir() -> TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

/// Writes `inside` (relative to the project, its working directory) and
/// then tries `$OUTSIDE`. Exit 0: both written. Exit 40: the outside write
/// was refused. Exit 41: the inside write failed.
const FAKE_AGENT: &str = r#"#!/bin/sh
echo started > started || exit 41
mkdir -p sub && echo inside > sub/inside.txt || exit 41
if (echo escaped > "$OUTSIDE/escape.txt") 2>/dev/null; then exit 0; fi
exit 40
"#;

struct Fixture {
    project: TempDir,
    outside: TempDir,
    sessions: TempDir,
    agent: PathBuf,
}

fn fixture() -> Fixture {
    let project = dir();
    // Its own repository root: the project directory of a session is the
    // enclosing git work tree, which would otherwise be this checkout (and
    // contain the "outside" directories).
    fs::create_dir(project.path().join(".git")).unwrap();
    let agent = project.path().join("fake-agent.sh");
    write_executable(&agent, FAKE_AGENT);
    Fixture {
        project,
        outside: dir(),
        sessions: dir(),
        agent,
    }
}

impl Fixture {
    fn run(&self, extra: &[&str]) -> Command {
        let mut cmd = entangle();
        let home = self.sessions.path().join("home");
        fs::create_dir_all(&home).unwrap();
        cmd.current_dir(self.project.path())
            .env("HOME", home)
            .env("ENTANGLE_SESSIONS_DIR", self.sessions.path().join("s"))
            .env("OUTSIDE", self.outside.path())
            .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE")
            .args(["agent", "run", "claude-code", "--config"])
            .arg(no_servers(self.project.path()))
            .arg("--bin")
            .arg(&self.agent)
            .args(extra);
        cmd
    }
    fn escaped(&self) -> bool {
        self.outside.path().join("escape.txt").exists()
    }
    fn inside(&self) -> bool {
        self.project.path().join("sub/inside.txt").exists()
    }
}

fn landlock() -> bool {
    let has = entangle_sandbox::probe().landlock_abi.is_some();
    if !has {
        // Set in CI on Linux: there a skipped enforcement test is a failure.
        assert!(
            std::env::var("ENTANGLE_REQUIRE_LANDLOCK_TESTS").map_or(true, |v| v != "1"),
            "ENTANGLE_REQUIRE_LANDLOCK_TESTS=1 but this kernel has no Landlock"
        );
        eprintln!("skipping: this kernel has no Landlock");
    }
    has
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn sandboxed_agent_writes_in_the_project_and_not_outside_the_allowlist() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let out = f.run(&[]).output().unwrap();
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(40), "outside write refused: {err}");
    assert!(f.inside(), "the project directory is writable");
    assert!(!f.escaped(), "nothing was written outside the allowlist");
    // The session start reports the sandbox, and never claims a network
    // restriction.
    assert!(err.contains("sandbox: Landlock ABI"), "{err}");
    assert!(err.contains("network egress NOT restricted"), "{err}");
    let project = fs::canonicalize(f.project.path()).unwrap();
    assert!(
        err.contains(&format!("writable: {}", project.display())),
        "{err}"
    );
}

#[test]
fn sandbox_write_flag_extends_the_allowlist() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let out = f
        .run(&["--sandbox-write", f.outside.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(f.escaped(), "a --sandbox-write path is writable");

    // A path that does not exist is refused before the agent starts.
    let f = fixture();
    let out = f.run(&["--sandbox-read", "/no/such/dir"]).output().unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("ENTANGLE-E0682"), "{}", stderr(&out));
    assert!(!f.project.path().join("started").exists());
}

#[test]
fn no_sandbox_runs_unconfined_with_a_loud_warning() {
    let f = fixture();
    let out = f.run(&["--no-sandbox"]).output().unwrap();
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(f.inside() && f.escaped(), "nothing is confined");
    assert!(err.contains("warning: --no-sandbox"), "{err}");
    assert!(err.contains("WITHOUT the OS sandbox"), "{err}");
    assert!(!err.contains("sandbox: Landlock"), "{err}");
}

#[test]
fn landlock_unavailable_degrades_with_a_clear_message() {
    let f = fixture();
    let out = f
        .run(&[])
        .env("ENTANGLE_AGENT_SANDBOX_PROBE", "no-landlock")
        .output()
        .unwrap();
    let err = stderr(&out);
    // The agent still starts; its filesystem access is not confined, and
    // the warning says so and why.
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(f.escaped());
    assert!(err.contains("warning:"), "{err}");
    assert!(err.contains("NOT confined"), "{err}");
    assert!(err.contains("Landlock is not available"), "{err}");
    assert!(err.contains("--require-sandbox"), "{err}");
}

#[test]
fn require_sandbox_refuses_to_start_without_landlock() {
    let f = fixture();
    let out = f
        .run(&["--require-sandbox"])
        .env("ENTANGLE_AGENT_SANDBOX_PROBE", "no-landlock")
        .output()
        .unwrap();
    let err = stderr(&out);
    assert!(!out.status.success());
    assert!(err.contains("ENTANGLE-E0680"), "{err}");
    assert!(
        !f.project.path().join("started").exists(),
        "the agent must not have been started"
    );
    // The session directory is cleaned up all the same.
    let left = fs::read_dir(f.sessions.path().join("s"))
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(left, 0);

    // --no-sandbox and --require-sandbox contradict each other.
    let out = fixture()
        .run(&["--require-sandbox", "--no-sandbox"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("cannot be used with"));
}

#[test]
fn require_sandbox_starts_where_landlock_works() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let out = f.run(&["--require-sandbox"]).output().unwrap();
    assert_eq!(out.status.code(), Some(40), "{}", stderr(&out));
}

/// The session config directory is readable inside the sandbox (the agent
/// must load its gateway-routed MCP config) but not writable for an agent
/// that does not keep state there.
#[test]
fn session_config_is_readable_and_not_writable() {
    if !landlock() {
        return;
    }
    let f = fixture();
    // `$2` is the --mcp-config path.
    let script = "#!/bin/sh\ncat \"$2\" > /dev/null || exit 50\n\
                  if (echo x >> \"$2\") 2>/dev/null; then exit 51; fi\nexit 0\n";
    fs::write(&f.agent, script).unwrap();
    let out = f.run(&[]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

fn doctor(home: &Path) -> Command {
    let mut cmd = entangle();
    cmd.arg("doctor").env("HOME", home);
    cmd
}

#[test]
fn doctor_reports_the_agent_sandbox() {
    let home = tempfile::tempdir().unwrap();
    let out = doctor(home.path())
        .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = stdout
        .lines()
        .find(|l| l.contains("agent sandbox"))
        .unwrap_or_else(|| panic!("no agent sandbox line:\n{stdout}"));
    assert!(line.contains("network egress NOT restricted"), "{line}");
    if entangle_sandbox::probe().landlock_abi.is_some() {
        assert!(line.contains("Landlock ABI"), "{line}");
    }

    let out = doctor(home.path())
        .env("ENTANGLE_AGENT_SANDBOX_PROBE", "no-landlock")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = stdout
        .lines()
        .find(|l| l.contains("agent sandbox"))
        .unwrap_or_else(|| panic!("no agent sandbox line:\n{stdout}"));
    assert!(line.contains("[warn]"), "{line}");
    assert!(
        line.contains("can read and write every file you can"),
        "{line}"
    );
    assert!(line.contains("NO filesystem allowlist"), "{line}");
}

/// Spec §8.3 wrapper item 3: the informational shell-history note. Counts
/// only — the commands themselves never appear in the output.
#[test]
fn doctor_shell_history_note_counts_without_printing_commands() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join(".bash_history"),
        "ls\nclaude --resume SECRET-SESSION-NAME\nentangle agent run claude-code\n\
         codex exec 'private prompt text'\nclaude\n",
    )
    .unwrap();
    let line_of = |out: &std::process::Output| {
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = stdout
            .lines()
            .find(|l| l.contains("shell history"))
            .unwrap_or_else(|| panic!("no shell history line:\n{stdout}"))
            .to_owned();
        (stdout, line)
    };
    let out = doctor(home.path())
        .env_remove("HISTFILE")
        .env_remove("ENTANGLE_DOCTOR_NO_HISTORY")
        .output()
        .unwrap();
    let (stdout, line) = line_of(&out);
    assert!(
        line.contains("[ok]"),
        "informational, not a warning: {line}"
    );
    assert!(line.contains("3 of the last 5 history entries"), "{line}");
    assert!(
        line.contains("claude: 2") && line.contains("codex: 1"),
        "{line}"
    );
    assert!(line.contains("ENTANGLE_DOCTOR_NO_HISTORY"), "{line}");
    let all = format!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(!all.contains("SECRET-SESSION-NAME") && !all.contains("private prompt"));

    // Opt-out: the file is not read.
    let out = doctor(home.path())
        .env_remove("HISTFILE")
        .env("ENTANGLE_DOCTOR_NO_HISTORY", "1")
        .output()
        .unwrap();
    let (_, line) = line_of(&out);
    assert!(
        line.contains("[skip]") && line.contains("not read"),
        "{line}"
    );

    // No history file at all.
    let empty = tempfile::tempdir().unwrap();
    let out = doctor(empty.path())
        .env_remove("HISTFILE")
        .env_remove("ENTANGLE_DOCTOR_NO_HISTORY")
        .output()
        .unwrap();
    let (_, line) = line_of(&out);
    assert!(line.contains("no shell history file found"), "{line}");

    // Review finding 14: with the wrapper shim enabled a history entry may
    // have been a wrapped run; the note says the count may include those.
    assert!(!line_of(
        &doctor(home.path())
            .env_remove("HISTFILE")
            .env_remove("ENTANGLE_DOCTOR_NO_HISTORY")
            .output()
            .unwrap()
    )
    .1
    .contains("may include runs"));
    fs::create_dir_all(home.path().join(".entangle")).unwrap();
    fs::write(
        home.path().join(".entangle/config.toml"),
        "[wrappers]\ninstall = true\n",
    )
    .unwrap();
    let out = doctor(home.path())
        .env_remove("HISTFILE")
        .env_remove("ENTANGLE_DOCTOR_NO_HISTORY")
        .output()
        .unwrap();
    let (_, line) = line_of(&out);
    assert!(line.contains("may include runs"), "{line}");
    assert!(line.contains("3 of the last 5 history entries"), "{line}");
}

/// Spec §8.3.1: Aider, Cline and Continue are deferred (their MCP config
/// formats could not be verified). Asking for one says so, with the reason,
/// instead of "unknown agent"; and no wrapper shim is generated for them.
#[test]
fn deferred_agents_are_refused_with_the_reason() {
    for agent in ["aider", "cline", "continue"] {
        let out = entangle().args(["agent", "run", agent]).output().unwrap();
        let err = stderr(&out);
        assert!(!out.status.success());
        assert!(err.contains("ENTANGLE-E0689"), "{err}");
        assert!(err.contains("not supported yet"), "{err}");
        assert!(err.contains("could not be confirmed offline"), "{err}");
        assert!(
            err.contains("claude-code"),
            "lists what is supported: {err}"
        );
    }
    let out = entangle().args(["agent", "list"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.contains("aider") && stdout.contains("not supported yet"),
        "{stdout}"
    );

    let home = tempfile::tempdir().unwrap();
    let out = entangle()
        .env("HOME", home.path())
        .args(["wrapper", "status"])
        .output()
        .unwrap();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!all.contains("aider"), "no shim for a deferred host: {all}");
}

/// Review finding 1(b): the daemon's RPC token lives next to its socket in
/// `~/.entangle`, which the agent's allowlist never includes, so a
/// sandboxed agent that connects to the socket cannot authenticate.
#[test]
fn sandboxed_agent_cannot_read_the_daemon_token() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let home = dir();
    let token = entangle_rpc::auth::token_path(&home.path().join(".entangle/sock"));
    fs::create_dir_all(token.parent().unwrap()).unwrap();
    fs::write(&token, "daemon-token").unwrap();
    let agent = f.project.path().join("read-token.sh");
    write_executable(
        &agent,
        "#!/bin/sh\nif cat \"$TOKEN\" >/dev/null 2>&1; then exit 50; fi\nexit 51\n",
    );
    let mut cmd = entangle();
    cmd.current_dir(f.project.path())
        .env("HOME", home.path())
        .env("TOKEN", &token)
        .env("ENTANGLE_SESSIONS_DIR", f.sessions.path().join("s"))
        .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE")
        .args(["agent", "run", "claude-code", "--config"])
        .arg(no_servers(f.project.path()))
        .arg("--bin")
        .arg(&agent);
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(51), "{}", stderr(&out));
    // Without the sandbox the same script reads it (the test is meaningful).
    let out = cmd.arg("--no-sandbox").output().unwrap();
    assert_eq!(out.status.code(), Some(50), "{}", stderr(&out));
}

/// Spec §8.2: the project directory is writable for the agent, so a session
/// is refused where that would expose the home directory, the daemon's token
/// or other credentials, before the gateway or the agent starts.
#[test]
fn unsafe_project_directories_are_refused_before_anything_starts() {
    let f = fixture();
    let base = dir();
    let home = base.path().join("home");
    for d in [".entangle/plugins/x", ".ssh", ".aws", "work"] {
        fs::create_dir_all(home.join(d)).unwrap();
    }
    std::os::unix::fs::symlink(home.join(".ssh"), base.path().join("link")).unwrap();
    let run = |cwd: &Path, extra: &[&str]| {
        let mut cmd = f.run(extra);
        cmd.current_dir(cwd).env("HOME", &home);
        cmd.output().unwrap()
    };
    // The parent of the home directory (`base`) has no `.git`, so it is
    // itself the project directory.
    for (cwd, shown) in [
        (base.path().to_path_buf(), "contains your home directory"),
        (home.clone(), "it is your home directory"),
        (home.join(".entangle"), "Entanglement's state directory"),
        (home.join(".entangle/plugins/x"), "lies in"),
        (home.join(".ssh"), "credentials are kept"),
        (base.path().join("link"), "credentials are kept"),
        (home.join(".aws"), "credentials are kept"),
    ] {
        // `current_dir` resolves the link; `cd link` in a shell gives the
        // same directory.
        let out = run(&cwd, &[]);
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{}: {err}", cwd.display());
        assert!(err.contains("ENTANGLE-E0683"), "{}: {err}", cwd.display());
        assert!(err.contains(shown), "{}: {err}", cwd.display());
        assert!(!cwd.join("started").exists(), "the agent must not start");
        assert!(!f.sessions.path().join("s").exists(), "no session was made");
        // More writable paths do not help, and the message does not say so.
        let out = run(
            &cwd,
            &["--sandbox-write", f.outside.path().to_str().unwrap()],
        );
        assert!(stderr(&out).contains("ENTANGLE-E0683"));
        assert!(!err.contains("--sandbox-write"), "{err}");
    }
    // Both remedies of the message work.
    let out = run(&home.join("work"), &[]);
    assert!(home.join("work/started").exists(), "{}", stderr(&out));
    let out = run(&home.join(".aws"), &["--no-sandbox"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}
