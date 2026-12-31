//! Real Seatbelt engagement on macOS (`sandbox-exec -p <generated SBPL>`).
//!
//! Compiled only on macOS; CI's macos-15 runners have `/usr/bin/sandbox-exec`.
//! The profile *text* is unit-tested on every platform in `seatbelt.rs`.
#![cfg(target_os = "macos")]

use std::path::PathBuf;

use std::net::IpAddr;
use std::sync::Arc;

use entangle_sandbox::egress::{self, EgressHost, EgressOptions, EgressScope};
use entangle_sandbox::net::{classify, AddrClass};
use entangle_sandbox::{
    confine_agent_command, plan, probe, sandboxed_command, sandboxed_command_with,
    seatbelt_agent_plan, AgentAccess, AgentProfile, EgressMode, InvokeLimits, Mechanism, Network,
    NetworkIsolation, Policy, SandboxProfile, Supervisor, SupervisorError,
};

fn testchild() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_entangle-sandbox-testchild"))
}

#[test]
fn trial_engagement_enforces_under_seatbelt() {
    if probe().sandbox_exec.is_none() {
        eprintln!("sandbox-exec not present; nothing to smoke-test");
        return;
    }
    match entangle_sandbox::trial::run_trial(Policy::default()) {
        entangle_sandbox::trial::TrialOutcome::Enforced { plan } => {
            assert!(matches!(plan.mechanism, Mechanism::Seatbelt { .. }));
        }
        other => panic!("Seatbelt trial did not enforce: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn plugin_runs_under_seatbelt_and_is_confined() {
    if probe().sandbox_exec.is_none() {
        eprintln!("sandbox-exec not present; nothing to smoke-test");
        return;
    }
    let scope = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret");
    std::fs::write(&secret, "x").unwrap();

    let p = SandboxProfile::new(testchild()).read_write(scope.path());
    let pl = plan(&p, probe(), Policy::default()).unwrap();
    let run = |req: String| {
        let cmd = sandboxed_command(&p, &pl).unwrap();
        async move {
            Supervisor::new("testchild", InvokeLimits::default())
                .invoke(cmd, req.as_bytes())
                .await
        }
    };

    assert_eq!(run("echo:hi".into()).await.unwrap(), b"hi");

    let inside = std::fs::canonicalize(scope.path()).unwrap().join("f");
    assert_eq!(
        run(format!("write:{}=ok", inside.display())).await.unwrap(),
        b"written"
    );

    match run(format!("read:{}", secret.display())).await {
        Err(SupervisorError::PluginError(msg)) => assert!(msg.starts_with("errno="), "{msg}"),
        other => panic!("read outside the profile was not denied: {other:?}"),
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    match run(format!("connect:{addr}")).await {
        Err(SupervisorError::PluginError(msg)) => assert!(msg.starts_with("errno="), "{msg}"),
        other => panic!("network was not denied: {other:?}"),
    }
}

/// An echo server on `127.0.0.1`, which the proxy of a test takes for the
/// public address of `good.example`.
async fn server() -> (std::net::SocketAddr, EgressOptions) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let entry = format!("good.example:{}", addr.port()).parse().unwrap();
    let scope = EgressScope {
        lan: false,
        hosts: vec![EgressHost::public(entry)],
    };
    let classify = |ip: IpAddr| match classify(ip) {
        AddrClass::Loopback => AddrClass::Wan,
        class => class,
    };
    let options = EgressOptions::new("smoke", scope).with_test_rules(
        classify,
        |_| false,
        Arc::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])),
    );
    (addr, options)
}

fn text(r: Result<Vec<u8>, SupervisorError>) -> String {
    match r {
        Ok(out) => String::from_utf8(out).unwrap(),
        Err(SupervisorError::PluginError(msg)) => msg,
        Err(other) => panic!("{other}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_plugin_reaches_the_proxy_only() {
    if probe().sandbox_exec.is_none() {
        eprintln!("sandbox-exec not present; nothing to smoke-test");
        return;
    }
    let (addr, options) = server().await;
    let p = SandboxProfile::new(testchild()).network(Network::Scoped);
    let pl = plan(&p, probe(), Policy::default()).unwrap();
    assert!(matches!(pl.network, NetworkIsolation::Scoped(_)));
    let run = |req: String| {
        let (proxy, child) = egress::start(options.clone(), EgressMode::HostLoopback).unwrap();
        let cmd = sandboxed_command_with(&p, &pl, Some(child), None).unwrap();
        async move {
            let r = Supervisor::new("testchild", InvokeLimits::default())
                .invoke(cmd, req.as_bytes())
                .await;
            drop(proxy);
            text(r)
        }
    };
    let granted = format!("proxy:good.example:{}", addr.port());
    assert_eq!(run(granted).await, "echoed");
    let refused = run("proxy:evil.example:443".into()).await;
    assert!(refused.starts_with("status=403"), "{refused}");
    let direct = run(format!("connect:{addr}")).await;
    assert!(direct.starts_with("errno="), "{direct}");
}

/// A job of launchd does not inherit the sandbox of the program that submits
/// it, so submitting one has to fail.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_cannot_start_a_program_through_launchd() {
    let access = AgentAccess {
        open_network: true,
        unix_sockets: false,
    };
    let Some(pl) = seatbelt_agent_plan(probe(), access) else {
        eprintln!("sandbox-exec not present; nothing to smoke-test");
        return;
    };
    let base = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = std::fs::canonicalize(base.path()).unwrap();
    let project = base.join("project");
    std::fs::create_dir_all(&project).unwrap();
    // Whether the job ran within ten seconds.
    let submit = |sandboxed: bool| {
        let marker = base.join(format!("ran-{sandboxed}"));
        let label = format!("entangle-test-{}-{sandboxed}", std::process::id());
        let mut cmd = std::process::Command::new("/bin/launchctl");
        cmd.args(["submit", "-l", &label, "--", "/usr/bin/touch"])
            .arg(&marker);
        if sandboxed {
            let profile = AgentProfile::new("/bin/launchctl", &project);
            confine_agent_command(&mut cmd, &profile, &pl, None, None).unwrap();
        }
        let _ = cmd.status().unwrap();
        let ran = (0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            marker.exists()
        });
        let _ = std::process::Command::new("/bin/launchctl")
            .args(["remove", &label])
            .status();
        ran
    };
    if !submit(false) {
        eprintln!("launchd does not take jobs here; nothing to smoke-test");
        return;
    }
    assert!(!submit(true), "the job ran outside the sandbox");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_is_confined_to_its_project_and_the_proxy() {
    let Some(pl) = seatbelt_agent_plan(probe(), AgentAccess::default()) else {
        eprintln!("sandbox-exec not present; nothing to smoke-test");
        return;
    };
    // Not in a temporary directory: those are writable.
    let base = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = std::fs::canonicalize(base.path()).unwrap();
    let (project, outside) = (base.join("project"), base.join("outside"));
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let profile = AgentProfile::new(testchild(), &project);
    let (addr, options) = server().await;
    let run = |req: String| {
        let (proxy, child) = egress::start(options.clone(), EgressMode::HostLoopback).unwrap();
        let mut cmd = std::process::Command::new(testchild());
        confine_agent_command(&mut cmd, &profile, &pl, Some(child), None).unwrap();
        async move {
            let r = Supervisor::new("agent", InvokeLimits::default())
                .invoke(cmd, req.as_bytes())
                .await;
            drop(proxy);
            text(r)
        }
    };
    let write = |dir: &std::path::Path| format!("write:{}=x", dir.join("f").display());
    assert_eq!(run(write(&project)).await, "written");
    let denied = run(write(&outside)).await;
    assert!(denied.starts_with("errno="), "{denied}");
    assert!(!outside.join("f").exists());
    assert_eq!(run("pty".into()).await, "pty");
    assert_eq!(
        run(format!("proxy:good.example:{}", addr.port())).await,
        "echoed"
    );
    let direct = run(format!("connect:{addr}")).await;
    assert!(direct.starts_with("errno="), "{direct}");
}
