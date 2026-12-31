//! What an agent of `entangle agent run` reaches over the network (spec
//! §8.3): the gateway, its API hosts and the hosts the user allowed.
//!
//! The agent is a shell script that asks its proxy for connections. Allowed
//! hosts are seen at a fake proxy of the user, so no test needs DNS or a
//! network.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use tempfile::TempDir;

#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;
use fake_exe::write_executable;

/// `ask HOST:PORT` prints the status line of the proxy for that destination.
const ASK: &str = r#"#!/bin/bash
ask() {
  local at=${HTTPS_PROXY#http://} login=
  case $at in *@*)
    login="Proxy-Authorization: Basic $(printf %s "${at%@*}" | base64 -w0)"$'\r\n'
    at=${at##*@} ;;
  esac
  exec 3<>"/dev/tcp/${at%:*}/${at#*:}" || exit 60
  printf 'CONNECT %s HTTP/1.1\r\n%s\r\n' "$1" "$login" >&3
  local line; IFS= read -r line <&3
  echo "asked $1: ${line%$'\r'}"
  exec 3>&-
}
"#;

/// Every variable that names a proxy; the tests set their own.
const PROXY_VARIABLES: [&str; 8] = [
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
];

struct Session {
    dir: TempDir,
    agent: PathBuf,
}

impl Session {
    /// A session whose agent runs `script`.
    fn new(script: &str) -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        for d in ["home/.entangle", "project/.git"] {
            fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        fs::write(dir.path().join("project/none.json"), "{}").unwrap();
        let agent = dir.path().join("project/agent.sh");
        write_executable(&agent, format!("{ASK}{script}\n"));
        Self { dir, agent }
    }

    fn config(self, text: &str) -> Self {
        fs::write(self.dir.path().join("home/.entangle/config.toml"), text).unwrap();
        self
    }

    fn run(&self, args: &[&str]) -> Command {
        let mut cmd = Command::cargo_bin("entangle").unwrap();
        cmd.current_dir(self.dir.path().join("project"))
            .env("HOME", self.dir.path().join("home"))
            .env("ENTANGLE_SESSIONS_DIR", self.dir.path().join("sessions"))
            .env_remove("ENTANGLE_AGENT_SANDBOX_PROBE");
        for name in PROXY_VARIABLES {
            cmd.env_remove(name);
        }
        cmd.args(["agent", "run", "claude-code", "--config", "none.json"])
            .arg("--bin")
            .arg(&self.agent)
            .args(args);
        cmd
    }
}

struct Ended {
    code: Option<i32>,
    out: String,
    err: String,
}

fn end(cmd: &mut Command) -> Ended {
    let out = cmd.output().unwrap();
    Ended {
        code: out.status.code(),
        out: String::from_utf8_lossy(&out.stdout).into_owned(),
        err: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// `true` when this host limits the network of an agent. With
/// `ENTANGLE_REQUIRE_NETNS_TESTS=1` (CI) a host that does not is a failure.
fn supported() -> bool {
    let host = entangle_sandbox::probe();
    let ok = host.net_namespace && host.seccomp && host.landlock_abi.is_some();
    if !ok {
        assert!(
            std::env::var("ENTANGLE_REQUIRE_NETNS_TESTS").map_or(true, |v| v != "1"),
            "ENTANGLE_REQUIRE_NETNS_TESTS=1, but this host has {}",
            host.describe()
        );
        eprintln!("skipping: {}", host.describe());
    }
    ok
}

/// A proxy of the user that grants every request. Returns its port and the
/// request heads it gets.
fn users_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&heads);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        }
    });
    (port, heads)
}

/// The list is the adapter's hosts, `[agent] allow_hosts` and
/// `--allow-host`. Other hosts are refused, do not reach the user's proxy, and
/// are shown at the end with the flag that allows them.
#[test]
fn only_listed_hosts_are_reached_and_the_others_are_shown() {
    if !supported() {
        return;
    }
    let (port, heads) = users_proxy();
    let s = Session::new(
        "for h in api.anthropic.com:443 from-config.example:443 from-flag.example:8443 \
         from-flag.example:443 evil.example:443 evil.example:443 127.0.0.1:22; do ask $h; done; \
         env",
    )
    .config("[agent]\nallow_hosts = [\"from-config.example\"]\n");
    let ended = end(s
        .run(&["--allow-host", "from-flag.example:8443"])
        .env("HTTPS_PROXY", format!("http://me:hunter2@127.0.0.1:{port}")));
    let Ended { code, out, err } = ended;
    assert_eq!(code, Some(0), "{out}{err}");
    let mut reached = Vec::new();
    for (host, status) in [
        ("api.anthropic.com:443", "200"),
        ("from-config.example:443", "200"),
        ("from-flag.example:8443", "200"),
        ("from-flag.example:443", "403"),
        ("evil.example:443", "403"),
        ("127.0.0.1:22", "403"),
    ] {
        let line = format!("asked {host}: HTTP/1.1 {status} ");
        assert!(out.contains(&line), "{line}: {out}");
        if status == "200" {
            reached.push(format!("CONNECT {host} HTTP/1.1"));
        }
    }
    let heads = heads.lock().unwrap();
    let asked: Vec<&str> = heads.iter().filter_map(|h| h.lines().next()).collect();
    assert_eq!(asked, reached, "what the user's proxy was asked for");
    assert!(heads[0].contains("Proxy-Authorization: Basic"), "{heads:?}");
    // The password of that proxy is for the proxy alone.
    assert!(!out.contains("hunter2"), "{out}");
    assert!(!out.contains(&port.to_string()), "{out}");

    assert!(
        err.contains("network limited to the gateway and the allowed hosts"),
        "{err}"
    );
    assert!(
        err.contains("from-config.example, from-flag.example:8443"),
        "{err}"
    );
    let summary = "network: 3 destinations were refused in this session\n  \
                   from-flag.example:443  (1 time)  allow with: --allow-host \
                   from-flag.example:443\n  \
                   evil.example:443  (2 times)  allow with: --allow-host evil.example:443\n  \
                   127.0.0.1:22  (1 time)  a loopback address\n";
    assert!(err.contains(summary), "{err}");
}

/// The configuration of the agent names the gateway at `127.0.0.1`, and that
/// address works inside the sandbox.
#[test]
fn the_gateway_is_reached_at_its_address() {
    if !supported() {
        return;
    }
    let s = Session::new(
        r#"port=$(grep -o '127.0.0.1:[0-9]*' "$2" | head -1 | cut -d: -f2)
exec 4<>"/dev/tcp/127.0.0.1/$port" || exit 61
printf 'POST /mcp/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n' >&4
IFS= read -r line <&4; echo "gateway: $line""#,
    );
    fs::write(
        s.dir.path().join("project/none.json"),
        r#"{"mcpServers": {"x": {"command": "true"}}}"#,
    )
    .unwrap();
    let ended = end(&mut s.run(&["--trust-new-servers"]));
    // Without the bearer token it refuses, so it did get the request.
    assert!(
        ended.out.contains("gateway: HTTP/1.1 401"),
        "{}{}",
        ended.out,
        ended.err
    );
    assert!(
        !ended.err.contains("refused in this session"),
        "{}",
        ended.err
    );
}

#[test]
fn mistakes_stop_the_session_before_anything_starts() {
    let run = |config: &str, args: &[&str], proxy: Option<&str>| {
        let s = Session::new("touch started").config(config);
        let mut cmd = s.run(args);
        if let Some(proxy) = proxy {
            cmd.env("ALL_PROXY", proxy);
        }
        let ended = end(&mut cmd);
        let started = s.dir.path().join("project/started").exists();
        assert!(!s.dir.path().join("sessions").exists() || started);
        (started, ended.err)
    };
    for (entry, why) in [
        ("*", "--net open"),
        ("localhost:3000", "loopback"),
        ("127.0.0.1", "loopback"),
        ("169.254.169.254", "metadata"),
        ("https://example.com", "without a scheme"),
        ("exa mple.com", "DNS name"),
    ] {
        let (started, err) = run("", &["--allow-host", entry], None);
        assert!(!started, "{entry}");
        assert!(
            err.contains("--allow-host: ENTANGLE-E0674"),
            "{entry}: {err}"
        );
        assert!(err.contains(why), "{entry}: {err}");
    }
    let config = "[agent]\nallow_hosts = [\"localhost\"]\n";
    let (started, err) = run(config, &[], None);
    assert!(
        !started && err.contains("[agent] allow_hosts: ENTANGLE-E0674"),
        "{err}"
    );

    let socks = Some("socks5://me:hunter2@proxy.example:1080");
    let (started, err) = run("", &[], socks);
    assert!(!started && err.contains("ENTANGLE-E0675"), "{err}");
    assert!(
        err.contains("--net open") && !err.contains("hunter2"),
        "{err}"
    );
    // Then the agent uses that proxy itself, and the list has no effect.
    let (started, err) = run(config, &["--net", "open"], socks);
    assert!(started, "{err}");
}

#[test]
fn an_open_network_leaves_the_proxy_variables_alone() {
    let s = Session::new("echo \"proxy=$HTTPS_PROXY\"");
    for open in [&["--net", "open"][..], &["--no-sandbox"]] {
        let args: Vec<&str> = open
            .iter()
            .copied()
            .chain(["--allow-host", "a.org"])
            .collect();
        let ended = end(s.run(&args).env("HTTPS_PROXY", "http://proxy.example:3128"));
        assert!(
            ended.out.contains("proxy=http://proxy.example:3128"),
            "{}",
            ended.out
        );
        assert!(
            ended.err.contains("--allow-host has no effect"),
            "{}",
            ended.err
        );
    }
}

/// On a host without network namespaces the session starts with a warning
/// that names what is open, and `--require-sandbox` refuses.
#[test]
fn a_host_without_namespaces_is_named() {
    let s = Session::new("touch started; ask evil.example:443");
    let faked = |args: &[&str]| {
        let _ = fs::remove_file(s.dir.path().join("project/started"));
        let ended = end(s.run(args).env("ENTANGLE_AGENT_SANDBOX_PROBE", "no-netns"));
        (s.dir.path().join("project/started").exists(), ended)
    };
    let (started, ended) = faked(&["--require-sandbox"]);
    assert!(
        !started && ended.err.contains("ENTANGLE-E0680"),
        "{}",
        ended.err
    );
    assert!(ended.err.contains("network namespace"), "{}", ended.err);

    let (started, ended) = faked(&[]);
    assert!(started, "{}", ended.err);
    assert!(
        ended.out.contains("asked evil.example:443: HTTP/1.1 403 "),
        "{}",
        ended.out
    );
    assert!(ended.err.contains("NOT fully limited"), "{}", ended.err);
    assert!(ended.err.contains("warning: "), "{}", ended.err);
    assert!(
        ended.err.contains("1 destination was refused"),
        "{}",
        ended.err
    );

    // The user's own choice is not a missing layer.
    if entangle_sandbox::probe()
        .landlock_abi
        .is_some_and(|a| a >= 3)
    {
        let (started, ended) =
            faked(&["--require-sandbox", "--net", "open", "--allow-unix-sockets"]);
        assert!(!started || ended.code == Some(60), "{}", ended.err);
        assert!(!ended.err.contains("ENTANGLE-E0680"), "{}", ended.err);
    }
}
