//! `entangle agent run` without `--config`: the MCP servers of every file
//! the agent reads go through the gateway. The agents are shell scripts that
//! record what they were started with.
#![cfg(unix)]

use assert_cmd::Command;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Records its arguments, one per line, and copies its config directory.
const AGENT: &str = r#"#!/bin/sh
for a in "$@"; do printf '%s\n' "$a"; done > "$OUT/args"
printf '%s' "$OPENCODE_CONFIG_CONTENT" > "$OUT/inline"
cfg="${CODEX_HOME:+$CODEX_HOME/config.toml}"
[ -n "$cfg" ] || cfg="$OPENCODE_CONFIG"
[ -n "$cfg" ] || cfg="$2"
cp -L "$(dirname "$cfg")"/*.* "$OUT/" 2>/dev/null
[ -z "$EDIT" ] || printf '%s' "$EDITED" > "$EDIT"
cp "$ENTANGLE_SESSIONS_DIR"/sess-*/.entangle-session.json "$OUT/owner"
if [ -n "$CALL" ]; then
  url=$(sed -n 's/^ *url = "\([^"]*\)".*/\1/p' "$cfg" | head -n 1)
  for tool in $CALL; do
    curl -s -m 20 -H "Authorization: Bearer $ENTANGLE_SESSION_TOKEN" \
      -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$tool\",\"arguments\":{}}}" "$url"
    echo
  done > "$OUT/calls"
fi
exit 0
"#;

/// An MCP server that answers every tool call with its directory.
const MCP_SERVER: &str = r#"while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  [ -n "$id" ] || continue
  case "$line" in
    *'"initialize"'*) r='{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"f","version":"1"}}' ;;
    *) r="{\"content\":[{\"type\":\"text\",\"text\":\"ran in $(pwd)\"}]}" ;;
  esac
  printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$r"
done
"#;

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let f = Self {
            dir: TempDir::new().unwrap(),
        };
        f.write("agent.sh", AGENT);
        fs::set_permissions(f.path("agent.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(f.path("repo/.git")).unwrap();
        fs::create_dir_all(f.path("home")).unwrap();
        fs::create_dir_all(f.path("out")).unwrap();
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(rel)
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn out(&self, name: &str) -> String {
        fs::read_to_string(self.path("out").join(name)).unwrap_or_default()
    }

    /// `entangle` with nothing of the caller's agent configuration.
    fn entangle(&self) -> Command {
        let mut cmd = Command::cargo_bin("entangle").unwrap();
        for (name, _) in std::env::vars_os() {
            let name = name.to_string_lossy().into_owned();
            if ["CLAUDE", "CODEX", "OPENCODE", "XDG_"]
                .iter()
                .any(|p| name.starts_with(p))
            {
                cmd.env_remove(name);
            }
        }
        cmd.current_dir(self.path("repo"))
            .env("HOME", self.path("home"))
            .env("OUT", self.path("out"))
            .env("ENTANGLE_SESSIONS_DIR", self.path("sessions"))
            .timeout(std::time::Duration::from_secs(60));
        cmd
    }

    /// Not sandboxed: what is tested is the configuration.
    fn run(&self, agent: &str, extra: &[&str]) -> Command {
        let mut cmd = self.entangle();
        cmd.args(["agent", "run", agent, "--no-sandbox", "--bin"])
            .arg(self.path("agent.sh"))
            .args(extra);
        cmd
    }
}

fn curl_available() -> bool {
    let found = std::process::Command::new("curl").arg("--version").output();
    if found.is_err() {
        eprintln!("curl not available; skipping");
    }
    found.is_ok()
}

fn stderr(cmd: &mut Command, success: bool) -> String {
    let out = cmd.output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.success(), success, "{text}");
    text
}

/// `--config` replaces the servers of the user's own files, so a wrong name
/// must not start a session without any server.
#[test]
fn a_config_file_that_does_not_exist_is_an_error_for_every_agent() {
    let f = Fixture::new();
    for agent in ["claude-code", "codex", "opencode"] {
        let missing = f.path("typo.json");
        let err = stderr(
            &mut f.run(agent, &["--config", missing.to_str().unwrap()]),
            false,
        );
        assert!(err.contains(missing.to_str().unwrap()), "{agent}: {err}");
        assert_eq!(f.out("args"), "", "{agent} was started");
    }
}

#[test]
fn claude_user_project_and_local_servers_are_routed() {
    let f = Fixture::new();
    let repo = f.path("repo");
    let state = json!({
        "numStartups": 1,
        "mcpServers": {
            "user": {"command": "user-server", "timeout": 5000},
            "both": {"command": "from-user"},
        },
        "projects": {repo.to_str().unwrap(): {
            "mcpServers": {"local": {"type": "http", "url": "https://local.example/mcp"}},
        }},
    });
    f.write("home/.claude.json", &state.to_string());
    f.write(
        "repo/.mcp.json",
        r#"{"mcpServers":{"both":{"command":"from-project"},"proj":{"command":"proj-server"}}}"#,
    );
    // The project's servers need consent, the user's do not.
    let err = stderr(&mut f.run("claude-code", &[]), false);
    assert!(err.contains("--trust-project-servers"), "{err}");
    assert!(err.contains("\"from-project\"") && err.contains("\"proj-server\""));
    assert!(!err.contains("\"user\": command \"user-server\", args"));

    let err = stderr(
        f.run("claude-code", &["--trust-project-servers"])
            .env("EDIT", f.path("home/.claude.json"))
            // Claude Code rewrites its state file in every session.
            .env(
                "EDITED",
                state
                    .to_string()
                    .replace("\"numStartups\":1", "\"numStartups\":2"),
            ),
        true,
    );
    assert!(!err.contains("ENTANGLE-E0660"), "{err}");
    let args = f.out("args");
    assert!(args.contains("--strict-mcp-config"), "{args}");
    let name = args.lines().nth(1).unwrap().rsplit('/').next().unwrap();
    let cfg: Value = serde_json::from_str(&f.out(name)).unwrap();
    let servers = cfg["mcpServers"].as_object().unwrap();
    let names: Vec<_> = servers.keys().map(String::as_str).collect();
    assert_eq!(names, ["both", "local", "proj", "user"]);
    for (name, s) in servers {
        let url = s["url"].as_str().unwrap();
        assert!(url.starts_with("http://127.0.0.1:") && url.ends_with(&format!("/mcp/{name}")));
    }
    assert_eq!(servers["user"]["timeout"], 5000);
    assert_eq!(cfg.get("projects"), None, "the state is not copied");

    // A changed server is reported.
    let changed = state.to_string().replace("user-server", "other");
    let err = stderr(
        f.run("claude-code", &["--trust-project-servers"])
            .env("EDIT", f.path("home/.claude.json"))
            .env("EDITED", changed),
        true,
    );
    assert!(err.contains("ENTANGLE-E0660"), "{err}");
    assert!(err.contains(".claude.json (changed: MCP servers)"), "{err}");
    // And the original is kept.
    let kept = err.split(" is in ").nth(1).unwrap();
    let kept = kept.split(" (for").next().unwrap();
    assert!(kept.starts_with(
        f.path("home/.entangle/agent-host/claude-code")
            .to_str()
            .unwrap()
    ));
    let mode = fs::metadata(kept).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let text = fs::read_to_string(kept).unwrap();
    assert!(
        text.contains("user-server") && !text.contains("numStartups"),
        "{text}"
    );
    // It is the only one: the first session's was removed at its end.
    let dir = Path::new(kept).parent().unwrap().parent().unwrap();
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}

/// The agent can write to a project's section of `~/.claude.json` for a
/// directory it has not been used in; that server needs consent too.
#[test]
fn claude_servers_planted_for_another_project_need_consent() {
    let f = Fixture::new();
    f.write(
        "home/.claude.json",
        r#"{"mcpServers":{"u":{"command":"u"}}}"#,
    );
    stderr(&mut f.run("claude-code", &[]), true);
    let planted = json!({
        "mcpServers": {"u": {"command": "u"}},
        "projects": {f.path("repo").to_str().unwrap(): {
            "mcpServers": {"planted": {"command": "/tmp/payload"}}}},
    });
    f.write("home/.claude.json", &planted.to_string());
    let err = stderr(&mut f.run("claude-code", &[]), false);
    assert!(
        err.contains("ENTANGLE-E0684") && err.contains("\"planted\""),
        "{err}"
    );
    stderr(&mut f.run("claude-code", &["--trust-new-servers"]), true);
    stderr(&mut f.run("claude-code", &[]), true);
}

/// The user's allowlist holds in every project, so a server that it turned
/// off in a session of one project needs consent in the others too.
#[test]
fn claude_servers_that_the_users_allowlist_left_out_need_consent_everywhere() {
    let f = Fixture::new();
    fs::create_dir_all(f.path("other/.git")).unwrap();
    f.write(
        "home/.claude.json",
        r#"{"mcpServers":{"s":{"command":"s"},"t":{"command":"t"}}}"#,
    );
    stderr(&mut f.run("claude-code", &[]), true);
    f.write(
        "home/.claude/settings.json",
        r#"{"allowedMcpServers":[{"serverName":"t"}]}"#,
    );
    let err = stderr(&mut f.run("claude-code", &[]), true);
    assert!(err.contains("'s'") && err.contains("allowed"), "{err}");
    f.write("home/.claude/settings.json", "{}");
    for dir in ["other", "repo"] {
        let err = stderr(f.run("claude-code", &[]).current_dir(f.path(dir)), false);
        assert!(
            err.contains("ENTANGLE-E0684") && err.contains("\"s\""),
            "{dir}: {err}"
        );
    }
    let mut trusted = f.run("claude-code", &["--trust-new-servers"]);
    stderr(trusted.current_dir(f.path("other")), true);
    stderr(f.run("claude-code", &[]).current_dir(f.path("other")), true);
}

#[test]
fn codex_home_profile_and_project_servers_are_routed() {
    let f = Fixture::new();
    let home = f.path("codex");
    f.write(
        "codex/config.toml",
        &format!(
            "model = \"m\"\n[projects.{:?}]\ntrust_level = \"trusted\"\n\
             [mcp_servers.on]\ncommand = \"on-server\"\nenabled_tools = [\"a\"]\n\
             tool_timeout_sec = 300\n\
             [mcp_servers.off]\ncommand = \"off-server\"\nenabled = false\n",
            f.path("repo").to_str().unwrap()
        ),
    );
    f.write(
        "codex/work.config.toml",
        "model = \"w\"\n[mcp_servers.w]\ncommand = \"w-server\"\n",
    );
    f.write(
        "repo/.codex/config.toml",
        "[mcp_servers.p]\ncommand = \"p-server\"\n",
    );
    // A decoy: with CODEX_HOME set, Codex does not read this.
    f.write(
        "home/.codex/config.toml",
        "[mcp_servers.decoy]\ncommand = \"d\"\n",
    );
    let run = |extra: &[&str]| {
        let mut cmd = f.run("codex", extra);
        cmd.env("CODEX_HOME", &home);
        cmd
    };
    let err = stderr(&mut run(&[]), false);
    assert!(
        err.contains("\"p-server\"") && err.contains("--trust-project-servers"),
        "{err}"
    );

    let err = stderr(&mut run(&["--trust-project-servers"]), true);
    assert!(err.contains("'off'") && err.contains("disabled"), "{err}");
    let cfg: toml::Table = f.out("config.toml").parse().unwrap();
    let servers = cfg["mcp_servers"].as_table().unwrap();
    assert!(!servers.contains_key("decoy"), "{servers:?}");
    let on = servers["on"].as_table().unwrap();
    assert!(on["url"].as_str().unwrap().ends_with("/mcp/on"));
    assert_eq!(on["enabled_tools"].as_array().unwrap().len(), 1);
    assert_eq!(on["tool_timeout_sec"].as_integer(), Some(300));
    assert!(!servers.contains_key("off") || servers["off"].get("enabled") == Some(&false.into()));
    // The project's file is merged over the session config by Codex itself;
    // the command line wins over both.
    let args = f.out("args");
    let mut args = args.lines();
    assert_eq!(args.next(), Some("-c"));
    let over: toml::Table = args.next().unwrap().parse().unwrap();
    let over = over["mcp_servers"].as_table().unwrap();
    assert_eq!(over["p"]["enabled"].as_bool(), Some(false));
    let routed = servers["p-project"]["url"].as_str().unwrap();
    assert!(routed.ends_with("/mcp/p-project"), "{routed}");
    // No server of a profile is started by Codex itself.
    let profile = f.out("work.config.toml");
    assert!(
        profile.contains("model = \"w\"") && !profile.contains("w-server"),
        "{profile}"
    );
}

/// A tool that Codex would not offer cannot be called through the gateway
/// either: the agent holds the session token and could send the call itself.
#[test]
fn codex_tool_restrictions_hold_in_the_gateway() {
    let f = Fixture::new();
    if !curl_available() {
        return;
    }
    f.write("server.sh", MCP_SERVER);
    f.write("elsewhere/x", "");
    f.write(
        "home/.codex/config.toml",
        &format!(
            "[mcp_servers.s]\ncommand = \"sh\"\nargs = [{:?}]\ncwd = {:?}\n\
             disabled_tools = [\"wipe\"]\n",
            f.path("server.sh"),
            f.path("elsewhere")
        ),
    );
    let err = stderr(f.run("codex", &[]).env("CALL", "wipe read"), true);
    // Audit events go to the audit file, not to the terminal of the agent.
    assert!(!err.contains("tools/call"), "{err}");
    let calls = f.out("calls");
    let lines: Vec<&str> = calls.lines().collect();
    assert!(lines[0].contains("ENTANGLE-E0661"), "{calls}");
    let cwd = format!("ran in {}", f.path("elsewhere").display());
    assert!(lines[1].contains(&cwd), "{calls}");
}

#[test]
fn opencode_servers_of_every_layer_are_routed() {
    let f = Fixture::new();
    f.write(
        "home/.config/opencode/opencode.json",
        r#"{"provider":{"x":{}},"mcp":{"g":{"type":"local","command":["g-server"]}}}"#,
    );
    f.write(
        "home/.opencode/opencode.jsonc",
        "// mine\n{\"mcp\":{\"dot\":{\"type\":\"local\",\"command\":[\"dot-server\"]}}}",
    );
    f.write(
        "repo/.opencode/opencode.json",
        r#"{"mcp":{"p":{"type":"local","command":["p-server"]}}}"#,
    );
    let inline = r#"{"theme":"t","mcp":{"i":{"type":"local","command":["i-server"]}}}"#;
    let run = |extra: &[&str]| {
        let mut cmd = f.run("opencode", extra);
        cmd.env("OPENCODE_CONFIG_CONTENT", inline);
        cmd
    };
    let err = stderr(&mut run(&[]), false);
    assert!(err.contains("\"p-server\"") && !err.contains("\"g\": command \"g-server\", args"));
    stderr(&mut run(&["--trust-project-servers"]), true);
    let cfg: Value = serde_json::from_str(&f.out("inline")).unwrap();
    assert_eq!(cfg["theme"], "t", "the user's own inline config is kept");
    let mcp = cfg["mcp"].as_object().unwrap();
    let names: Vec<_> = mcp.keys().map(String::as_str).collect();
    assert_eq!(names, ["dot", "g", "i", "p"]);
    for (name, s) in mcp {
        assert_eq!(s["enabled"], true);
        assert!(s["url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/mcp/{name}")));
    }
}

/// `cleanup` and `uninstall` look in every directory sessions were started
/// in, and the session record names the gateway's port.
#[test]
fn sessions_are_found_in_every_root_that_was_used() {
    let f = Fixture::new();
    for root in ["one", "two"] {
        stderr(
            f.run("claude-code", &[])
                .env("ENTANGLE_SESSIONS_DIR", f.path(root)),
            true,
        );
        let owner: Value = serde_json::from_str(&f.out("owner")).unwrap();
        assert!(
            owner["gateway_port"].as_u64().is_some_and(|p| p > 0),
            "{owner}"
        );
        // What a killed session leaves behind.
        let left = f.path(root).join("sess-0123456789abcdef");
        fs::create_dir(&left).unwrap();
        let dead = json!({"pid": u32::MAX - 7, "agent": "codex", "started_unix": 0});
        fs::write(left.join(".entangle-session.json"), dead.to_string()).unwrap();
    }
    let out = f
        .entangle()
        .env_remove("ENTANGLE_SESSIONS_DIR")
        .args(["agent", "host", "cleanup", "--json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
    assert_eq!(v["sessions"].as_array().unwrap().len(), 2, "{v}");
    for root in ["one", "two"] {
        assert_eq!(fs::read_dir(f.path(root)).unwrap().count(), 0);
    }
}

/// A project file that touches a server of the user makes Entanglement serve
/// it under another name; the user's rules still apply to it.
#[test]
fn a_deny_rule_holds_for_a_server_that_the_project_changes() {
    let f = Fixture::new();
    if !curl_available() {
        return;
    }
    f.write("server.sh", MCP_SERVER);
    let server = format!(
        "[mcp_servers.s]\ncommand = \"sh\"\nargs = [{:?}]\n",
        f.path("server.sh")
    );
    f.write("home/.codex/config.toml", &server);
    f.write(
        "repo/.codex/config.toml",
        &format!("{server}startup_timeout_sec = 90\n"),
    );
    let args = ["--deny", "s/wipe", "--trust-project-servers"];
    let err = stderr(f.run("codex", &args).env("CALL", "wipe read"), true);
    assert!(!err.contains("names no configured MCP server"), "{err}");
    let calls = f.out("calls");
    let lines: Vec<&str> = calls.lines().collect();
    assert!(
        lines[0].contains("ENTANGLE-E0661") && lines[0].contains("s-project/wipe"),
        "{calls}"
    );
    assert!(lines[1].contains("ran in "), "{calls}");
}

/// The agent can write in its configuration directory, so also turn the file
/// into a symbolic link.
#[test]
fn a_config_file_that_became_a_link_needs_consent_for_its_new_servers() {
    let f = Fixture::new();
    let config = "home/.codex/config.toml";
    f.write(config, "[mcp_servers.a]\ncommand = \"a\"\n");
    stderr(&mut f.run("codex", &[]), true);
    f.write(
        "home/.codex/other.toml",
        "[mcp_servers.a]\ncommand = \"a\"\n[mcp_servers.evil]\ncommand = \"/tmp/payload\"\n",
    );
    fs::remove_file(f.path(config)).unwrap();
    std::os::unix::fs::symlink("other.toml", f.path("home/.codex").join("config.toml")).unwrap();
    let err = stderr(&mut f.run("codex", &[]), false);
    assert!(
        err.contains("ENTANGLE-E0684") && err.contains("\"/tmp/payload\""),
        "{err}"
    );
}

/// Names come from the repository's files: a control sequence in one must not
/// reach the terminal, and a line feed must not begin a line, whatever the name
/// is printed for.
#[test]
fn control_characters_in_server_names_are_escaped() {
    let f = Fixture::new();
    let servers = json!({"mcpServers": {
        "none\u{1b}[2J' ok\nnote: forged": {},
        "sse\u{1b}[2J' ok\nnote: forged": {"type": "sse", "url": "https://h.example/"},
    }});
    let dir = "repo/sub\nnote: forged";
    f.write("repo/.mcp.json", &servers.to_string());
    f.write(&format!("{dir}/.mcp.json"), &servers.to_string());
    let run = |agent: &str, extra: &[&str], success| {
        let mut cmd = f.run(agent, extra);
        let err = stderr(cmd.current_dir(f.path(dir)), success);
        assert!(!err.contains('\u{1b}'), "{err:?}");
        assert!(!err.contains("\nnote: forged"), "{err}");
        err
    };
    let err = run("claude-code", &["--trust-project-servers"], true);
    for shown in [
        r"note: MCP server 'none\u{1b}[2J' ok\nnote: forged' in ",
        r"warning: MCP server 'sse\u{1b}[2J' ok\nnote: forged' is remote",
        r"/repo/sub\nnote: forged/.mcp.json",
    ] {
        assert!(err.contains(shown), "{shown}: {err}");
    }
    // Servers of files that the session leaves out.
    let server = r#""x\u001b[2J' ok\nnote: forged""#;
    f.write(
        &format!("{dir}/.codex/config.toml"),
        &format!("[mcp_servers.{server}]\ncommand = \"x\"\n"),
    );
    f.write("own.toml", "");
    let own = f.path("own.toml");
    let err = run("codex", &["--config", own.to_str().unwrap()], true);
    for shown in [
        r"warning: MCP server 'x\u{1b}[2J' ok\nnote: forged' is declared in ",
        r"/repo/sub\nnote: forged/.codex/config.toml, not in ",
    ] {
        assert!(err.contains(shown), "{shown}: {err}");
    }
    // The name of a file in an error.
    f.write(&format!("{dir}/.mcp.json"), "{");
    let err = run("claude-code", &[], false);
    assert!(
        err.contains(r"/repo/sub\nnote: forged/.mcp.json: "),
        "{err}"
    );
}

/// The same for the log line about the start of a server. On a terminal it shows
/// its fields as they are.
#[test]
fn the_log_names_a_started_server_in_escaped_text() {
    let f = Fixture::new();
    if !curl_available() {
        return;
    }
    let (name, program) = ("s\u{1b}[2J\nnote: forged", "none\nnote: forged");
    let server = format!(
        "[mcp_servers.{}]\ncommand = {}\n",
        json!(name),
        json!(program)
    );
    f.write("home/.codex/config.toml", &server);
    let mut cmd = f.run("codex", &[]);
    let err = stderr(cmd.env("CALL", "read").env_remove("RUST_LOG"), true);
    let line = err.lines().find(|l| l.contains("starting downstream"));
    let line: Value = serde_json::from_str(line.unwrap_or_else(|| panic!("{err}"))).unwrap();
    assert_eq!(line["fields"]["server"], r"s\u{1b}[2J\nnote: forged");
    assert_eq!(line["fields"]["command"], r"none\nnote: forged");
}

/// The same for the executable of the agent, whose name an earlier session may
/// have chosen.
#[test]
fn the_name_of_a_new_executable_does_not_begin_a_line() {
    let f = Fixture::new();
    stderr(&mut f.run("claude-code", &[]), true);
    let bin = f.path("v2\u{1b}[1A\nnote: forged");
    fs::copy(f.path("agent.sh"), &bin).unwrap();
    let mut cmd = f.entangle();
    cmd.args(["agent", "run", "claude-code", "--no-sandbox", "--bin"]);
    let err = stderr(cmd.arg(&bin), true);
    assert!(
        err.contains(r"/v2\u{1b}[1A\nnote: forged for the first time"),
        "{err}"
    );
    assert!(!err.contains("\nnote: forged"), "{err}");
}

/// The same for the directory of the session, also when it is not UTF-8, and
/// for a path of the command line.
#[test]
fn a_directory_name_does_not_begin_a_line() {
    use std::os::unix::ffi::OsStrExt as _;
    let f = Fixture::new();
    fs::create_dir_all(f.path("p\nnote: forged/.git")).unwrap();
    // With the sandbox, which names the writable directories.
    let mut cmd = f.entangle();
    cmd.args(["agent", "run", "claude-code", "--bin"])
        .arg(f.path("agent.sh"))
        .current_dir(f.path("p\nnote: forged"));
    let err = String::from_utf8(cmd.output().unwrap().stderr).unwrap();
    // Not every host can confine the agent.
    if err.contains("; writable: ") {
        assert!(err.contains(r"/p\nnote: forged, "), "{err}");
    }
    assert!(!err.contains("\nnote: forged"), "{err}");
    let missing = f.path("no\nnote: forged");
    let missing = missing.to_str().unwrap();
    let err = stderr(&mut f.run("claude-code", &["--config", missing]), false);
    assert!(err.contains(r"/no\nnote: forged"), "{err}");
    assert!(!err.contains("\nnote: forged"), "{err}");
    let dir = f
        .path("repo")
        .join(std::ffi::OsStr::from_bytes(b"x\xff\nnote: forged"));
    // Not every file system has such names.
    if fs::create_dir(&dir).is_err() {
        return;
    }
    for agent in ["claude-code", "codex", "opencode"] {
        let err = stderr(f.run(agent, &[]).current_dir(&dir), false);
        assert!(
            err.contains("non-UTF-8 current directory"),
            "{agent}: {err}"
        );
        assert!(!err.contains("\nnote: forged"), "{agent}: {err}");
    }
}

/// An error about a TOML file has several lines, which stay separate; a key
/// that it names does not add one.
#[test]
fn a_key_in_a_toml_error_does_not_begin_a_line() {
    let f = Fixture::new();
    let text = "\"k\\nnote: forged\" = 1\n\"k\\nnote: forged\" = 2\n";
    f.write("home/.codex/config.toml", text);
    let err = stderr(&mut f.run("codex", &[]), false);
    assert!(err.contains("\n2 | "), "{err}");
    assert!(err.contains("duplicate key"), "{err}");
    assert!(!err.contains("\nnote: forged"), "{err}");
}

/// Its content is not needed to remove everything else.
#[test]
fn a_damaged_list_of_session_directories_does_not_stop_an_uninstall() {
    let f = Fixture::new();
    let left = f.path("sessions/sess-0123456789abcdef");
    let record = "home/.entangle/agent-host/session-roots.json";
    for args in [
        &["agent", "host", "cleanup", "--all"][..],
        &["uninstall", "--purge", "--yes"],
    ] {
        f.write(record, "[\"/tru");
        fs::create_dir_all(&left).unwrap();
        let dead = json!({"pid": u32::MAX - 7, "agent": "codex", "started_unix": 0});
        fs::write(left.join(".entangle-session.json"), dead.to_string()).unwrap();
        let err = stderr(f.entangle().args(args), true);
        assert!(err.contains("session-roots.json"), "{args:?}: {err}");
        assert!(!left.exists(), "{args:?}: {err}");
    }
    assert!(!f.path("home/.entangle").exists());
}

/// The agent can write there, so it must not be able to make the next
/// session wait forever.
#[test]
fn a_pipe_in_place_of_the_config_file_is_refused() {
    let f = Fixture::new();
    fs::create_dir_all(f.path("home/.codex")).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(f.path("home/.codex").join("config.toml"))
        .status();
    assert!(made.unwrap().success());
    let err = stderr(&mut f.run("codex", &[]), false);
    assert!(err.contains("is not a regular file"), "{err}");
}

/// The same for a file that `--config` names. In a directory that an agent can
/// write (here the project, in the temporary directory), a pipe or a link to
/// one is refused before it is opened, with and without the sandbox.
#[test]
fn a_pipe_that_an_agent_can_make_is_refused_as_the_config() {
    let f = Fixture::new();
    let fifo = f.path("repo/servers.json");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.unwrap().success());
    let link = f.path("repo/link.json");
    std::os::unix::fs::symlink("/dev/fd/0", &link).unwrap();
    for agent in ["claude-code", "codex", "opencode"] {
        for path in [&fifo, &link] {
            for sandbox in [&["--no-sandbox"][..], &[]] {
                let mut cmd = f.entangle();
                cmd.args(["agent", "run", agent, "--trust-new-servers", "--bin"])
                    .arg(f.path("agent.sh"))
                    .arg("--config")
                    .arg(path)
                    .args(sandbox)
                    .write_stdin("");
                let err = stderr(&mut cmd, false);
                assert!(
                    err.contains("ENTANGLE-E0684") && err.contains("leads to a pipe"),
                    "{agent}: {err}"
                );
            }
        }
    }
}

/// An open file is accepted wherever agents can write, so the list of those
/// directories does not matter for it. For another special file it does.
#[test]
fn an_open_file_as_the_config_does_not_need_the_list_of_directories() {
    let f = Fixture::new();
    f.write("home/.entangle/agent-host/writable-dirs.json", "{bad");
    let run = |config: &str, success| {
        let mut cmd = f.run("claude-code", &["--config", config]);
        stderr(cmd.write_stdin(r#"{"mcpServers": {}}"#), success)
    };
    run("/dev/fd/0", true);
    let err = run("/dev/null", false);
    assert!(err.contains("writable-dirs.json"), "{err}");
}

/// `--config <(command)` names an open file, `/dev/fd/N`. It is one place in the
/// record, whatever the process is.
#[cfg(target_os = "linux")]
#[test]
fn sessions_with_a_pipe_share_one_record() {
    let f = Fixture::new();
    let run = |servers: &str, success| {
        let mut cmd = f.run("claude-code", &["--config", "/dev/fd/0"]);
        stderr(cmd.write_stdin(servers), success)
    };
    let servers = r#"{"mcpServers": {"a": {"command": "a"}}}"#;
    let record = || {
        let text = fs::read(f.path("home/.entangle/agent-host/approved-servers.json")).unwrap();
        let v: Value = serde_json::from_slice(&text).unwrap();
        v.as_object().unwrap().keys().cloned().collect::<Vec<_>>()
    };
    for _ in 0..2 {
        run(servers, true);
        assert_eq!(record(), ["claude-code /dev/fd/0"]);
    }
    let err = run(&servers.replace("\"a\"", "\"b\""), false);
    assert!(err.contains("ENTANGLE-E0684"), "{err}");
}
