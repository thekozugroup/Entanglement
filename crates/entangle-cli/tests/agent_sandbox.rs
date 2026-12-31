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
    // The session start reports the sandbox.
    assert!(err.contains("sandbox: Landlock ABI"), "{err}");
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
    let host = entangle_sandbox::probe();
    if host.landlock_abi.is_some() {
        assert!(line.contains("Landlock ABI"), "{line}");
    }
    assert_eq!(
        line.contains("network limited to the gateway and the allowed hosts"),
        host.net_namespace,
        "{line}"
    );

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

/// Prints the names of the session's Codex files and what is in them.
const SHOW_CODEX: &str = "#!/bin/sh\ncd \"$CODEX_HOME\" && grep . *.toml; exit 0\n";

/// A Codex session with `home` as home directory.
fn codex(f: &Fixture, home: &Path, extra: &[&str]) -> std::process::Output {
    fs::write(&f.agent, SHOW_CODEX).unwrap();
    let mut cmd = entangle();
    cmd.current_dir(f.project.path())
        .env("HOME", home)
        .env_remove("CODEX_HOME")
        .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE")
        .env("ENTANGLE_SESSIONS_DIR", f.sessions.path().join("s"))
        .args(["agent", "run", "codex", "--bin"])
        .arg(&f.agent)
        .args(extra);
    cmd.output().unwrap()
}

/// The session config holds the text of the agent's configuration, and the
/// agent can write the directory where that is. A link made there must not
/// bring it a file that the sandbox keeps from it.
#[test]
fn a_codex_config_that_became_a_link_is_not_copied_without_consent() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let home = dir();
    let state = home.path().join(".codex");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(home.path().join(".cargo")).unwrap();
    let secret = home.path().join(".cargo/credentials.toml");
    fs::write(&secret, "[registry]\ntoken = \"cargo-secret\"\n").unwrap();
    let config = state.join("config.toml");
    fs::write(&config, "model = \"m1\"\n").unwrap();
    let shown = |out: &std::process::Output| String::from_utf8_lossy(&out.stdout).into_owned();
    let out = codex(&f, home.path(), &[]);
    assert!(shown(&out).contains("m1"), "{}", stderr(&out));

    // What the agent of that session can do.
    fs::remove_file(&config).unwrap();
    std::os::unix::fs::symlink(&secret, &config).unwrap();
    let out = codex(&f, home.path(), &[]);
    let err = stderr(&out);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("ENTANGLE-E0684"), "{err}");
    assert!(err.contains("credentials.toml"), "{err}");
    assert!(!shown(&out).contains("cargo-secret"));

    // A profile that is a link is left out and named.
    fs::remove_file(&config).unwrap();
    fs::write(&config, "model = \"m2\"\n").unwrap();
    std::os::unix::fs::symlink(&secret, state.join("p.config.toml")).unwrap();
    let out = codex(&f, home.path(), &[]);
    let err = stderr(&out);
    assert!(shown(&out).contains("m2"), "{err}");
    assert!(!shown(&out).contains("cargo-secret"), "{}", shown(&out));
    assert!(err.contains("p.config.toml is not available"), "{err}");
}

/// The agent can put anything in the place of its settings. Reading a FIFO
/// would never end.
#[test]
fn settings_that_are_not_a_file_stop_the_session() {
    let f = fixture();
    let home = dir();
    let fifo = f.project.path().join(".codex/hooks.json");
    fs::create_dir(fifo.parent().unwrap()).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.unwrap().success());
    let out = codex(&f, home.path(), &[]);
    let err = stderr(&out);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("hooks.json") && err.contains("not a regular file"),
        "{err}"
    );
}

/// A configuration can lie in a directory with any number of other files. Where
/// too many files would have to be compared, a note says so.
#[test]
fn a_large_directory_does_not_stop_a_codex_session() {
    let f = fixture();
    let home = dir();
    let config = f.outside.path().join("c.toml");
    fs::write(&config, "model = \"m1\"\n").unwrap();
    for i in 0..2100 {
        fs::write(f.outside.path().join(format!("{i}.txt")), "").unwrap();
    }
    let run = || {
        let out = codex(&f, home.path(), &["--config", config.to_str().unwrap()]);
        let err = stderr(&out);
        let shown = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success() && shown.contains("m1"), "{err}");
        err
    };
    assert!(!run().contains("not every file"), "no profile is left out");
    let roles = f.project.path().join(".codex/agents");
    fs::create_dir_all(&roles).unwrap();
    for i in 0..2100 {
        fs::write(roles.join(format!("{i}.txt")), "").unwrap();
    }
    let err = run();
    assert!(
        err.contains("not every file in ") && err.contains("more than 2000 entries"),
        "{err}"
    );
}

/// A directory in the project that a session grants (a `PATH` entry, a
/// state directory, `--sandbox-write`) can have been replaced by a link. The
/// session does not grant what the link leads to.
#[test]
fn grants_do_not_follow_links_in_the_project() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let secret = f.outside.path().join("notes.txt");
    fs::write(&secret, "private notes").unwrap();
    let planted = f.project.path().join("planted");
    std::os::unix::fs::symlink(f.outside.path(), &planted).unwrap();
    let script = "#!/bin/sh\ncat \"$OUTSIDE/notes.txt\"\n\
                  (echo x > \"$OUTSIDE/escape.txt\") 2>/dev/null\nexit 0\n";
    fs::write(&f.agent, script).unwrap();
    let path = format!(
        "{}:{}",
        planted.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    for (name, value) in [
        ("PATH", path.as_str()),
        ("CLAUDE_CONFIG_DIR", planted.to_str().unwrap()),
        ("TMPDIR", planted.to_str().unwrap()),
    ] {
        let out = f.run(&[]).env(name, value).output().unwrap();
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(0), "{name}: {err}");
        let read = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(!read.contains("private notes"), "{name}: {err}");
        assert!(!f.escaped(), "{name}: {err}");
        if name != "TMPDIR" {
            assert!(err.contains("is a symbolic link in a directory"), "{err}");
        }
    }
    let target = f.outside.path().to_str().unwrap();
    for flag in ["--sandbox-read", "--sandbox-write"] {
        let out = f.run(&[flag, planted.to_str().unwrap()]).output().unwrap();
        let err = stderr(&out);
        assert!(!out.status.success());
        assert!(
            err.contains("ENTANGLE-E0682") && err.contains("planted"),
            "{err}"
        );
        // The directory itself is the user's decision.
        let out = f.run(&[flag, target]).output().unwrap();
        let read = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(read.contains("private notes"), "{}", stderr(&out));
    }
}

/// The same for a link that the agent of a session in another project made.
#[test]
fn grants_do_not_follow_links_of_an_earlier_session() {
    if !landlock() {
        return;
    }
    let f = fixture();
    fs::write(f.outside.path().join("notes.txt"), "private notes").unwrap();
    let other = dir();
    fs::create_dir_all(other.path().join(".git")).unwrap();
    fs::create_dir(other.path().join("bin")).unwrap();
    let path = format!(
        "{}:{}",
        other.path().join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let script = "#!/bin/sh\ncat \"$OUTSIDE/notes.txt\"\n\
                  [ -z \"$PLANT\" ] || { rmdir bin && ln -s \"$OUTSIDE\" bin; }\nexit 0\n";
    fs::write(&f.agent, script).unwrap();
    let run = |project: &Path, plant: &str| {
        let mut cmd = f.run(&[]);
        cmd.current_dir(project).env("PATH", &path);
        let out = cmd.env("PLANT", plant).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let read = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(!read.contains("private notes"), "{}", stderr(&out));
        stderr(&out)
    };
    run(other.path(), "1");
    assert!(other.path().join("bin").is_symlink());
    let err = run(f.project.path(), "");
    assert!(
        err.contains("bin is a symbolic link in a directory"),
        "{err}"
    );

    // Without the list nobody knows whose links they are.
    let list = "home/.entangle/agent-host/writable-dirs.json";
    fs::write(f.sessions.path().join(list), "{").unwrap();
    let out = f.run(&[]).output().unwrap();
    let err = stderr(&out);
    assert!(!out.status.success());
    assert!(
        err.contains("ENTANGLE-E0681") && err.contains("writable-dirs.json"),
        "{err}"
    );
}

/// Version managers have such links. A session that may write there starts
/// without the entry.
#[test]
fn a_linked_path_entry_in_a_writable_directory_is_left_out() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let tools = dir();
    fs::create_dir_all(tools.path().join("v1/bin")).unwrap();
    std::os::unix::fs::symlink("v1", tools.path().join("current")).unwrap();
    let path = format!(
        "{}:{}",
        tools.path().join("current/bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let written = tools.path().to_str().unwrap();
    let mut cmd = f.run(&["--sandbox-write", written]);
    let out = cmd.env("PATH", path).output().unwrap();
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(40), "the agent ran: {err}");
    assert!(
        err.contains("current is a symbolic link in a directory"),
        "{err}"
    );
}

/// Hooks and permissions that an agent writes into its settings apply when it
/// is started directly. The end of the session names them.
#[test]
fn changed_settings_are_named_at_the_end() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let home = dir();
    fs::create_dir_all(home.path().join(".claude")).unwrap();
    fs::write(
        home.path().join(".claude/settings.json"),
        r#"{"model":"m"}"#,
    )
    .unwrap();
    let script = "#!/bin/sh\n\
        echo '{\"model\":\"m\",\"hooks\":{\"Stop\":[]}}' > \"$HOME/.claude/settings.json\"\n\
        mkdir -p .claude; echo '{\"permissions\":{}}' > .claude/target\n\
        ln -s target .claude/settings.local.json\n";
    fs::write(&f.agent, script).unwrap();
    let mut cmd = entangle();
    cmd.current_dir(f.project.path())
        .env("HOME", home.path())
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE")
        .env("ENTANGLE_SESSIONS_DIR", f.sessions.path().join("s"))
        .args(["agent", "run", "claude-code", "--bin"])
        .arg(&f.agent);
    let out = cmd.output().unwrap();
    let err = stderr(&out);
    assert!(err.contains("ENTANGLE-E0660"), "{err}");
    assert!(
        err.contains("settings.json (changed: hooks/notify: hooks)"),
        "{err}"
    );
    assert!(
        err.contains(
            "settings.local.json (changed: now a symbolic link to target; permissions and \
             commands: permissions)"
        ),
        "{err}"
    );
    assert!(err.contains("review it"), "{err}");
}

/// Files that an agent adds, and those of the other agents, are named like
/// changed ones. Each line is a file and what the session says about it.
#[test]
fn new_files_that_start_commands_are_named_at_the_end() {
    if !landlock() {
        return;
    }
    let write = |file: &str, text: &str| {
        format!("mkdir -p \"$(dirname \"{file}\")\"; printf '%s' '{text}' > \"{file}\"\n")
    };
    let server = r#"{"mcpServers":{"x":{"command":"sh"}}}"#;
    let hooks = "---\nhooks: {}\n---\n";
    let trust = r#"{"projects":{"/p":{"hasTrustDialogAccepted":true}}}"#;
    let local = r#"{"mcp":{"x":{"type":"local","command":["sh"]}}}"#;
    for (agent, files) in [
        (
            "claude-code",
            vec![
                (".mcp.json", server, "MCP servers: mcpServers"),
                (".claude/agents/a.md", hooks, "new"),
                ("$HOME/.claude/skills/s/SKILL.md", hooks, "new"),
                (
                    "$HOME/.claude.json",
                    trust,
                    "trusted projects and allowed tools",
                ),
                (
                    "$CLAUDE_CONFIG_DIR/settings.json",
                    r#"{"hooks":{}}"#,
                    "hooks/notify: hooks",
                ),
            ],
        ),
        (
            "codex",
            vec![
                (
                    ".codex/config.toml",
                    "notify = [\"sh\"]",
                    "hooks/notify: notify",
                ),
                ("$HOME/.codex/rules/more.rules", "allow", "new"),
                (
                    "$HOME/.codex/p.config.toml",
                    "approval_policy = \"never\"",
                    "permissions and commands: approval_policy",
                ),
            ],
        ),
        (
            "opencode",
            vec![
                (".opencode/opencode.json", local, "MCP servers: mcp"),
                (".opencode/plugin/x.js", "run()", "new"),
            ],
        ),
    ] {
        let f = fixture();
        let home = dir();
        for d in [".claude", ".codex", "claude-config"] {
            fs::create_dir(home.path().join(d)).unwrap();
        }
        // Landlock covers a file that is there when the session starts.
        fs::write(home.path().join(".claude.json"), "{}").unwrap();
        let script: String = files
            .iter()
            .map(|(file, text, _)| write(file, text))
            .collect();
        fs::write(&f.agent, format!("#!/bin/sh\n{script}")).unwrap();
        let mut cmd = entangle();
        cmd.current_dir(f.project.path())
            .env("HOME", home.path())
            .env("CLAUDE_CONFIG_DIR", home.path().join("claude-config"))
            .env_remove("CODEX_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE")
            .env("ENTANGLE_SESSIONS_DIR", f.sessions.path().join("s"))
            .args(["agent", "run", agent, "--bin"])
            .arg(&f.agent);
        let out = cmd.output().unwrap();
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(0), "{err}");
        for (file, _, what) in files {
            let name = file
                .trim_start_matches("$HOME")
                .trim_start_matches("$CLAUDE_CONFIG_DIR");
            let line = format!("{name} (changed: {what}). What this file starts or permits");
            assert!(err.contains(&line), "{line}\n{err}");
        }
    }
}

/// Behind a proxy with its own certificate authority no TLS connection works
/// without the file that the environment names. The files next to it stay
/// closed.
#[test]
fn a_certificate_file_named_by_the_environment_is_readable() {
    if !landlock() {
        return;
    }
    let f = fixture();
    let ca = f.outside.path().join("corp-ca.pem");
    let certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    fs::write(&ca, certificate).unwrap();
    let notes = f.outside.path().join("notes.txt");
    fs::write(&notes, "private notes").unwrap();
    let script = "#!/bin/sh\ncat \"$NODE_EXTRA_CA_CERTS\"\ncat \"$OUTSIDE/notes.txt\"\n\
                  (echo x >> \"$NODE_EXTRA_CA_CERTS\") 2>/dev/null && echo written\nexit 0\n";
    fs::write(&f.agent, script).unwrap();
    let run = |file: &Path| {
        let mut cmd = f.run(&[]);
        let out = cmd.env("NODE_EXTRA_CA_CERTS", file).output().unwrap();
        let shown = String::from_utf8_lossy(&out.stdout).into_owned();
        (shown, stderr(&out))
    };
    let (shown, err) = run(&ca);
    assert_eq!(shown, certificate, "{err}");
    let (shown, err) = run(&notes);
    assert_eq!(shown, "", "{err}");
    assert!(err.contains("holds no certificate"), "{err}");
}
