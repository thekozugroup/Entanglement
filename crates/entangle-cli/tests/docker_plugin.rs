//! The Docker plugin (`plugins/docker`) from the catalog to a tool call:
//! `entangle plugins install docker` builds, signs and trusts it, a daemon
//! loads it, and an agent under `entangle agent run --entangle-tools` uses it
//! through the MCP gateway while the plugin runs in its OS sandbox.
//!
//! Docker is the fake server that the plugin's own tests use. Those tests
//! (`cd plugins/docker && cargo test`) cover each operation and refusal.
//! Linux-only, because loading engages the real OS sandbox.
#![cfg(target_os = "linux")]

#[path = "../../../plugins/docker/tests/support/mod.rs"]
mod support;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use entangle_bin::{config, server, state::DaemonState};
use entangle_peers::PeerStore;
use entangle_runtime::Kernel;
use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_signing::{IdentityKeyPair, Keyring};
use entangle_types::peer_id::PeerId;
use serde_json::{json, Value};
use support::FakeDocker;

/// A `--config` file without servers. The file has to exist.
fn no_servers(dir: &Path) -> PathBuf {
    let path = dir.join("no-servers.json");
    std::fs::write(&path, "{}").unwrap();
    path
}

/// The agent side: a no-op in a normal test run. Started by the CLI
/// (`FAKE_AGENT_RESULT` set), it makes the tool calls of `FAKE_AGENT_CALLS`
/// at the `entangle` route of its session config and records the results.
#[test]
fn fake_agent_client() {
    let Some(result) = std::env::var_os("FAKE_AGENT_RESULT") else {
        return;
    };
    let cfg = std::fs::read_to_string(std::env::var("FAKE_AGENT_MCP_CONFIG").unwrap()).unwrap();
    let cfg: Value = serde_json::from_str(&cfg).unwrap();
    let url = cfg["mcpServers"]["entangle"]["url"].as_str().unwrap();
    let token = std::env::var("ENTANGLE_SESSION_TOKEN").unwrap();
    let calls: Vec<Value> =
        serde_json::from_str(&std::env::var("FAKE_AGENT_CALLS").unwrap()).unwrap();
    let (addr, path) = url
        .strip_prefix("http://")
        .and_then(|u| u.split_once('/'))
        .unwrap();
    let mut answers = Vec::new();
    for (id, call) in calls.iter().enumerate() {
        let body = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "docker", "arguments": {"input": call.to_string()}},
        })
        .to_string();
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        write!(
            s,
            "POST /{path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\
             Authorization: Bearer {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        let body = text.split_once("\r\n\r\n").unwrap().1;
        answers.push(serde_json::from_str::<Value>(body).unwrap()["result"].clone());
    }
    std::fs::write(result, Value::from(answers).to_string()).unwrap();
}

fn entangle(home: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("entangle"));
    cmd.env("HOME", home).env_remove("ENTANGLE_CATALOG");
    // The plugin's dependencies come from the real cargo directory, where
    // the build of this test put the same versions.
    if std::env::var_os("CARGO_HOME").is_none() {
        if let Some(real) = std::env::var_os("HOME") {
            cmd.env("CARGO_HOME", Path::new(&real).join(".cargo"));
        }
    }
    cmd
}

fn success(cmd: &mut std::process::Command) -> String {
    let out = cmd.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{cmd:?}\n{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    text
}

/// Start a daemon for `home` with the keyring found there.
async fn daemon(home: &Path) -> entangle_rpc::Client {
    let dir = home.join(".entangle");
    let cfg = config::load_config(&dir.join("config.toml")).unwrap();
    let keyring = Keyring::load(
        &dir.join("keyring.toml"),
        &entangle_signing::RevocationSet::new(),
    )
    .unwrap();
    let kernel = Arc::new(Kernel::new(config::kernel_config(&cfg, &dir), keyring).unwrap());
    let pool = WorkerPool::new();
    let identity = IdentityKeyPair::generate();
    let local = PeerId::from_public_key_bytes(identity.public().as_bytes());
    let state = Arc::new(DaemonState::new(
        kernel.clone(),
        Arc::new(Dispatcher::new(pool.clone(), kernel, local)),
        pool,
        PeerStore::new(),
        identity,
        "docker-plugin".into(),
    ));
    let socket = dir.join("sock");
    let path = socket.clone();
    tokio::spawn(async move {
        let _ = server::serve(path, state).await;
    });
    let client = entangle_rpc::Client::new(&socket);
    for _ in 0..200 {
        if client.version().await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    client
}

/// Run `calls` as an agent session; the tool results in order.
fn agent(tmp: &Path, home: &Path, calls: &[Value]) -> Vec<Value> {
    let project = tmp.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    let exe = std::env::current_exe().unwrap();
    let script = project.join("fake-agent.sh");
    // `$2` is the --mcp-config path the CLI passes first.
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nFAKE_AGENT_MCP_CONFIG=\"$2\" exec '{}' --exact fake_agent_client --nocapture\n",
            exe.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let result = project.join("result.json");
    success(
        entangle(home)
            .current_dir(&project)
            .env("ENTANGLE_SESSIONS_DIR", tmp.join("sessions"))
            .env("FAKE_AGENT_RESULT", &result)
            .env("FAKE_AGENT_CALLS", Value::from(calls).to_string())
            .args(["agent", "run", "claude-code", "--entangle-tools"])
            .arg("--config")
            .arg(no_servers(&project))
            .arg("--bin")
            .arg(&script)
            // The agent is this test binary: let the sandbox run it.
            .arg("--sandbox-read")
            .arg(exe.parent().unwrap()),
    );
    serde_json::from_str(&std::fs::read_to_string(&result).unwrap()).unwrap()
}

/// The plugin's output in a tool result that must not be an error.
fn output(result: &Value) -> Value {
    assert_eq!(result["isError"], false, "{result}");
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_manages_containers_through_the_gateway() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    success(entangle(&home).args(["init", "--non-interactive"]));
    let catalog = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins");
    let installed = success(
        entangle(&home)
            .env(
                "CARGO_TARGET_DIR",
                Path::new(env!("CARGO_TARGET_TMPDIR")).join("docker-plugin"),
            )
            .args(["plugins", "install", "docker", "--no-load", "--catalog"])
            .arg(catalog),
    );
    assert!(installed.contains("tier 5, native"), "{installed}");

    let client = daemon(&home).await;
    let id = client
        .plugins_load(&home.join(".entangle/plugins/docker"))
        .await
        .unwrap()
        .plugin_id;
    let (publisher, _) = id.split_once('/').unwrap();

    // A socket path is limited to about 100 bytes, so not under `tmp`.
    let short = tempfile::tempdir().unwrap();
    let socket = short.path().canonicalize().unwrap().join("docker.sock");
    let docker = FakeDocker::start(&socket);
    docker.0.lock().unwrap().images = vec!["app:1".into()];
    docker.add("db", "postgres:17", json!({}));

    // Loading made the directory the operator writes docker.toml to.
    let data: PathBuf = home
        .join(".entangle/data/plugins")
        .join(publisher)
        .join("docker");
    let work = tmp.path().canonicalize().unwrap().join("work");
    std::fs::create_dir(&work).unwrap();
    std::fs::write(
        data.join("docker.toml"),
        format!(
            "images = [\"app:1\"]\nlogs = \"all\"\nsocket = {socket:?}\n\
             [[mounts]]\nname = \"work\"\nsource = {work:?}\ntarget = \"/work\"\n\
             [[mounts]]\nname = \"sock\"\nsource = {:?}\ntarget = \"/sock\"\n",
            socket.parent().unwrap()
        ),
    )
    .unwrap();

    let calls = [
        json!({"op": "help"}),
        json!({"op": "run", "image": "app:1", "mounts": ["work"]}),
        json!({"op": "list"}),
        json!({"op": "logs", "container": "db"}),
        json!({"op": "run", "image": "postgres:17"}),
        json!({"op": "run", "image": "app:1", "mounts": ["sock"]}),
        json!({"op": "remove", "container": "db", "force": true}),
        json!({"op": "run", "image": "app:1", "privileged": true}),
    ];
    let (dir, agent_home) = (tmp.path().to_owned(), home.clone());
    let answers = tokio::task::spawn_blocking(move || agent(&dir, &agent_home, &calls))
        .await
        .unwrap();

    assert_eq!(output(&answers[0])["allowed"]["images"], json!(["app:1"]));
    let run = output(&answers[1]);
    let list = output(&answers[2]);
    assert_eq!(list["total"], 2, "{list}");
    assert_eq!(output(&answers[3])["logs"], "started\n");
    for (answer, code) in [
        (&answers[4], "E0252"),
        (&answers[5], "E0254"),
        (&answers[6], "E0253"),
        (&answers[7], "E0251"),
    ] {
        assert_eq!(answer["isError"], true, "{answer}");
        assert!(answer.to_string().contains(code), "{code}: {answer}");
    }

    // One container was created, for this plugin, and nothing was removed.
    let state = docker.0.lock().unwrap();
    let changes: Vec<_> = state.seen.iter().filter(|r| r.method != "GET").collect();
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert_eq!(state.containers.len(), 2);
    let created = &state.containers[1];
    assert_eq!(
        created["Name"],
        format!("/{}", run["container"].as_str().unwrap())
    );
    assert_eq!(
        created["Config"]["Labels"]["dev.entanglement.plugin"],
        format!("{publisher}/docker")
    );
    assert_eq!(created["HostConfig"]["Mounts"][0]["Source"], json!(work));
}
