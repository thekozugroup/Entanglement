//! Real enforcement of the agent-session sandbox (`entangle_sandbox::agent`)
//! on Linux: a child confined with the agent profile can write inside its
//! project directory and nowhere outside the allowlist, reaches the gateway
//! and the allowed hosts over the network and nothing else, keeps its
//! process-group calls, and loses Unix sockets, raw sockets and namespaces.
//!
//! Directories are created under `CARGO_TARGET_TMPDIR`, not the system
//! temporary directory: `/tmp` is on the agent allowlist, so a file there
//! would not be "outside".
#![cfg(target_os = "linux")]

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use entangle_sandbox::egress::{self, EgressHost, EgressOptions};
use entangle_sandbox::net::{classify, AddrClass};
use entangle_sandbox::{
    agent_plan, confine_agent_command, probe, AgentAccess, AgentFilesystem, AgentPlan,
    AgentProfile, EgressEnforcement, EgressMode, EgressScope, HostSupport, InvokeLimits, Platform,
    Supervisor, SupervisorError,
};

fn testchild() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_entangle-sandbox-testchild"))
}

fn dir() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

async fn call(
    profile: &AgentProfile,
    plan: &AgentPlan,
    req: &str,
) -> Result<Vec<u8>, SupervisorError> {
    let options = EgressOptions::new("agent", EgressScope::default());
    call_with(profile, plan, options, req).await
}

/// Run one request with the proxy that `plan` needs.
async fn call_with(
    profile: &AgentProfile,
    plan: &AgentPlan,
    options: EgressOptions,
    req: &str,
) -> Result<Vec<u8>, SupervisorError> {
    let (_proxy, child) = plan
        .egress
        .mode()
        .map(|mode| egress::start(options, mode).expect("proxy"))
        .unzip();
    let mut cmd = std::process::Command::new(&profile.program);
    confine_agent_command(&mut cmd, profile, plan, child, None).expect("confine");
    Supervisor::new("agent-testchild", InvokeLimits::default())
        .invoke(cmd, req.as_bytes())
        .await
}

fn text(r: Result<Vec<u8>, SupervisorError>) -> String {
    match r {
        Ok(out) => String::from_utf8(out).unwrap(),
        Err(SupervisorError::PluginError(msg)) => msg,
        Err(other) => panic!("{other}"),
    }
}

fn errno(r: Result<Vec<u8>, SupervisorError>) -> i32 {
    match r {
        Err(SupervisorError::PluginError(msg)) => msg
            .strip_prefix("errno=")
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("unexpected error text: {msg}")),
        other => panic!("expected the child to report a denial, got {other:?}"),
    }
}

/// The plan this host supports. The enforcement tests need Landlock; a host
/// without it is covered by `landlock_unavailable_*` below.
fn host_plan() -> Option<AgentPlan> {
    host_plan_with(AgentAccess::default())
}

fn host_plan_with(access: AgentAccess) -> Option<AgentPlan> {
    let plan = agent_plan(probe(), access);
    if plan.filesystem_confined() {
        Some(plan)
    } else {
        // Set in CI on Linux: there a skipped enforcement test is a failure.
        assert!(
            std::env::var("ENTANGLE_REQUIRE_LANDLOCK_TESTS").map_or(true, |v| v != "1"),
            "ENTANGLE_REQUIRE_LANDLOCK_TESTS=1 but the agent sandbox has no Landlock here: {}",
            plan.describe()
        );
        eprintln!("skipping: {}", plan.describe());
        None
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sandboxed_agent_writes_inside_the_project_and_not_outside_the_allowlist() {
    let Some(plan) = host_plan() else { return };
    let project = dir();
    let outside = dir();
    let profile = AgentProfile::new(testchild(), project.path());

    let inside = project.path().join("src/new.txt");
    std::fs::create_dir(project.path().join("src")).unwrap();
    let out = call(
        &profile,
        &plan,
        &format!("write:{}=hello", inside.display()),
    )
    .await
    .expect("a write inside the project directory must succeed");
    assert_eq!(out, b"written");
    assert_eq!(std::fs::read_to_string(&inside).unwrap(), "hello");

    let target = outside.path().join("escape.txt");
    let e = errno(call(&profile, &plan, &format!("write:{}=x", target.display())).await);
    assert_eq!(e, libc_eacces(), "write outside the allowlist");
    assert!(!target.exists(), "the file must not have been created");

    // An existing file outside is neither writable nor readable.
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "top secret").unwrap();
    let e = errno(call(&profile, &plan, &format!("write:{}=x", secret.display())).await);
    assert_eq!(e, libc_eacces());
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "top secret");
    let e = errno(call(&profile, &plan, &format!("read:{}", secret.display())).await);
    assert_eq!(e, libc_eacces(), "read outside the allowlist");
}

#[tokio::test(flavor = "multi_thread")]
async fn extra_read_write_and_read_only_paths_are_honoured() {
    let Some(plan) = host_plan() else { return };
    let project = dir();
    let state = dir();
    let reference = dir();
    std::fs::write(reference.path().join("doc.txt"), "reference").unwrap();
    let profile = AgentProfile::new(testchild(), project.path())
        .read_write(state.path())
        .read_only(reference.path());

    let f = state.path().join("history.json");
    call(&profile, &plan, &format!("write:{}={{}}", f.display()))
        .await
        .expect("the agent's own state directory is writable");
    let doc = reference.path().join("doc.txt");
    let out = call(&profile, &plan, &format!("read:{}", doc.display()))
        .await
        .expect("a read-only path is readable");
    assert_eq!(out, b"reference");
    let e = errno(call(&profile, &plan, &format!("write:{}=x", doc.display())).await);
    assert_eq!(e, libc_eacces(), "a read-only path is not writable");
}

#[tokio::test(flavor = "multi_thread")]
async fn temp_directories_are_writable() {
    let Some(plan) = host_plan() else { return };
    let project = dir();
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let profile = AgentProfile::new(testchild(), project.path());
    let f = tmp.path().join("scratch");
    call(&profile, &plan, &format!("write:{}=1", f.display()))
        .await
        .expect("/tmp is writable for an agent");
}

/// The control groups are not on the allowlist, for reading either, and no
/// grant can add them. The rest of `/sys` can be read.
#[tokio::test(flavor = "multi_thread")]
async fn control_groups_are_out_of_reach() {
    use entangle_sandbox::cgroup::overlaps_mount;
    for path in entangle_sandbox::agent::AGENT_SYSTEM_READ_EXEC {
        assert!(!overlaps_mount(std::path::Path::new(path)), "{path}");
    }
    let Some(plan) = host_plan() else { return };
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let Some(at) = mounts
        .lines()
        .find(|l| l.contains(" - cgroup"))
        .and_then(|l| l.split(' ').nth(4))
    else {
        eprintln!("skipping: no cgroup file system is mounted");
        return;
    };
    let project = dir();
    let profile = || AgentProfile::new(testchild(), project.path());
    let file = format!("{at}/cgroup.procs");
    assert!(std::fs::read(&file).is_ok(), "{file} can be read outside");
    let e = errno(call(&profile(), &plan, &format!("read:{file}")).await);
    assert_eq!(e, libc_eacces());

    let link = dir();
    let link = link.path().join("link");
    std::os::unix::fs::symlink(at, &link).unwrap();
    for path in [
        std::path::Path::new(at),
        std::path::Path::new("/sys"),
        std::path::Path::new("/"),
        &link,
    ] {
        for profile in [profile().read_only(path), profile().read_write(path)] {
            let mut cmd = std::process::Command::new(testchild());
            let open = AgentPlan {
                egress: EgressEnforcement::Open,
                ..plan.clone()
            };
            let err = confine_agent_command(&mut cmd, &profile, &open, None, None)
                .unwrap_err()
                .to_string();
            assert!(err.starts_with("ENTANGLE-E0682"), "{path:?}: {err}");
            assert!(err.contains("cgroup file system"), "{path:?}: {err}");
        }
    }
}

/// The plan in a network namespace. With `ENTANGLE_REQUIRE_NETNS_TESTS=1`
/// (CI) a host without one is a failure.
fn namespace_plan(access: AgentAccess) -> Option<AgentPlan> {
    let plan = host_plan_with(access)?;
    if plan.egress == EgressEnforcement::Namespace && plan.seccomp {
        return Some(plan);
    }
    assert!(
        std::env::var("ENTANGLE_REQUIRE_NETNS_TESTS").map_or(true, |v| v != "1"),
        "ENTANGLE_REQUIRE_NETNS_TESTS=1 but the plan is: {}",
        plan.describe()
    );
    eprintln!("skipping: {}", plan.describe());
    None
}

/// An echo server on the host's `127.0.0.1`.
async fn server() -> SocketAddr {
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
    addr
}

/// A proxy for which `127.0.0.1` is the public address of every name, and
/// `api.example` is the one allowed host.
fn api_only(port: u16, gateway_port: Option<u16>) -> EgressOptions {
    let entry = format!("api.example:{port}").parse().unwrap();
    let scope = EgressScope {
        lan: false,
        hosts: vec![EgressHost::public(entry)],
    };
    let classify = |ip: IpAddr| match classify(ip) {
        AddrClass::Loopback => AddrClass::Wan,
        class => class,
    };
    let mut options = EgressOptions::new("agent", scope).with_test_rules(
        classify,
        |_| false,
        Arc::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])),
    );
    options.gateway_port = gateway_port;
    options
}

/// An agent reaches the gateway at its usual address and the allowed hosts
/// through the proxy. Inside, it can do what test suites do.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_reaches_the_gateway_and_the_allowed_hosts_only() {
    let Some(plan) = namespace_plan(AgentAccess::default()) else {
        return;
    };
    let project = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    let api = server().await;
    let gateway = server().await;
    let run = |req: String| {
        let options = api_only(api.port(), Some(gateway.port()));
        let (profile, plan) = (&profile, &plan);
        async move { call_with(profile, plan, options, &req).await }
    };
    let allowed = format!("api.example:{}", api.port());
    assert_eq!(text(run(format!("proxy:{allowed}")).await), "echoed");
    let refused = text(run("proxy:evil.example:443".into()).await);
    assert!(
        refused.starts_with("status=403 ENTANGLE-E0676"),
        "{refused}"
    );
    assert_eq!(text(run(format!("connect:{gateway}")).await), "connected");
    // Another service of the host.
    let e = errno(run(format!("connect:{api}")).await);
    assert_eq!(
        e, 111,
        "ECONNREFUSED: nothing listens there in the namespace"
    );
    // An address outside.
    let e = errno(run("connect:192.0.2.1:443".into()).await);
    assert_eq!(
        e, 101,
        "ENETUNREACH: there is no route out of the namespace"
    );

    for (req, want) in [
        ("local-server", "served"),
        ("pty", "pty"),
        ("setsid", "escaped"),
        ("fds", ""),
    ] {
        assert_eq!(text(run(req.into()).await), want, "{req}");
    }
    assert_eq!(
        errno(run("raw".into()).await),
        libc_eacces(),
        "raw IP socket"
    );
    assert_eq!(errno(run("unshare".into()).await), 1, "EPERM");
}

/// `--net open`: the network of the host, still without Unix sockets.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_network_is_the_network_of_the_host() {
    let access = AgentAccess {
        open_network: true,
        unix_sockets: false,
    };
    let Some(plan) = host_plan_with(access) else {
        return;
    };
    let project = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    let addr = server().await;
    let connect = format!("connect:{addr}");
    assert_eq!(text(call(&profile, &plan, &connect).await), "connected");
    // Shells need sessions and process groups (refused for native plugins).
    assert_eq!(text(call(&profile, &plan, "setsid").await), "escaped");
    if plan.seccomp {
        let e = errno(call(&profile, &plan, "raw").await);
        assert_eq!(e, libc_eacces(), "raw IP socket");
        let e = errno(call(&profile, &plan, "unshare").await);
        assert_eq!(e, 1, "unshare(CLONE_NEWUSER|CLONE_NEWNET) must be EPERM");
        let e = errno(call(&profile, &plan, "abstract:entangle-none").await);
        assert_eq!(e, libc_eacces(), "Unix sockets stay closed");
    }
}

/// `--sandbox-max-open-files` counts for the agent, not for the descriptors
/// that this process has open.
#[tokio::test(flavor = "multi_thread")]
async fn a_descriptor_limit_does_not_keep_the_agent_from_starting() {
    let Some(plan) = host_plan() else { return };
    let project = dir();
    let mut profile = AgentProfile::new(testchild(), project.path());
    profile.limits.open_files = Some(32);
    let held: Vec<_> = (0..64)
        .map(|_| std::fs::File::open("/dev/null").unwrap())
        .collect();
    assert_eq!(text(call(&profile, &plan, "nofile").await), "32");
    drop(held);
}

/// Where there is no namespace the port rules of Landlock are left.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_namespace_landlock_limits_the_ports() {
    let host = HostSupport {
        user_namespaces: false,
        net_namespace: false,
        ..probe().clone()
    };
    let plan = agent_plan(&host, AgentAccess::default());
    if plan.egress != EgressEnforcement::LandlockPort {
        eprintln!("skipping: {}", plan.describe());
        return;
    }
    let project = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    let api = server().await;
    let gateway = server().await;
    let run = |req: String| {
        let options = api_only(api.port(), Some(gateway.port()));
        let (profile, plan) = (&profile, &plan);
        async move { call_with(profile, plan, options, &req).await }
    };
    let allowed = format!("api.example:{}", api.port());
    assert_eq!(text(run(format!("proxy:{allowed}")).await), "echoed");
    assert_eq!(text(run(format!("connect:{gateway}")).await), "connected");
    for req in [
        format!("connect:{api}"),
        format!("udp:{api}"),
        "mptcp".to_owned(),
        "bind:127.0.0.1:0".to_owned(),
    ] {
        assert_eq!(errno(run(req.clone()).await), libc_eacces(), "{req}");
    }
    // Refused by the filter, whatever Landlock says about it.
    let fast_open = errno(run(format!("fastopen:{api}")).await);
    assert_eq!(fast_open, libc::EOPNOTSUPP);
}

/// A missing proxy, or one of the wrong kind, stops the session.
#[tokio::test]
async fn a_proxy_that_does_not_fit_the_plan_is_refused() {
    let project = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    let plan = |egress| AgentPlan {
        egress,
        ..agent_plan(probe(), AgentAccess::default())
    };
    let start = |mode| {
        let options = EgressOptions::new("agent", EgressScope::default());
        Some(egress::start(options, mode).unwrap().1)
    };
    for (enforcement, child) in [
        (EgressEnforcement::Namespace, None),
        (
            EgressEnforcement::Namespace,
            start(EgressMode::HostLoopback),
        ),
        (EgressEnforcement::Advisory, start(EgressMode::Namespace)),
        (EgressEnforcement::Open, start(EgressMode::Namespace)),
    ] {
        let mut cmd = std::process::Command::new(testchild());
        let err = confine_agent_command(&mut cmd, &profile, &plan(enforcement), child, None)
            .expect_err("must be refused")
            .to_string();
        assert!(err.starts_with("ENTANGLE-E0673"), "{enforcement:?}: {err}");
    }
}

/// TIOCSTI would let the agent type commands into the user's shell after it
/// exits (it shares the terminal). On a non-terminal the kernel answers
/// ENOTTY; the filter answers EPERM before the kernel looks at the file.
#[tokio::test(flavor = "multi_thread")]
async fn agent_cannot_inject_terminal_input() {
    let Some(plan) = host_plan() else { return };
    if !plan.seccomp {
        eprintln!("skipping: no seccomp on this host");
        return;
    }
    let project = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    // Unconfined, the request reaches the kernel.
    let mut cmd = std::process::Command::new(testchild());
    let r = Supervisor::new("agent-testchild", InvokeLimits::default())
        .invoke(
            {
                cmd.env_clear();
                cmd
            },
            b"tiocsti:/dev/null",
        )
        .await;
    assert_eq!(errno(r), 25, "ENOTTY without the sandbox");
    let e = errno(call(&profile, &plan, "tiocsti:/dev/null").await);
    assert_eq!(e, 1, "TIOCSTI must be EPERM inside the sandbox");
}

/// D-Bus, Docker, the ssh-agent, tmux and X11 listen on Unix sockets, with a
/// path or an abstract name. An agent cannot connect to one, however it makes
/// the socket, but it can make the connected pairs that runtimes use for the
/// pipes to their children.
#[tokio::test(flavor = "multi_thread")]
async fn unix_sockets_are_closed_unless_the_user_allows_them() {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener};
    let Some(plan) = host_plan() else { return };
    if !plan.seccomp {
        eprintln!("skipping: {}", plan.describe());
        return;
    }
    let project = dir();
    let outside = tempfile::tempdir().unwrap();
    let stream = outside.path().join("daemon.sock");
    let datagram = outside.path().join("log.sock");
    let _stream = UnixListener::bind(&stream).unwrap();
    let log = UnixDatagram::bind(&datagram).unwrap();
    log.set_nonblocking(true).unwrap();
    let name = format!("entangle-test-{}", std::process::id());
    let abstract_addr = SocketAddr::from_abstract_name(&name).unwrap();
    let _abstract = UnixListener::bind_addr(&abstract_addr).unwrap();
    let profile = AgentProfile::new(testchild(), project.path());

    for req in [
        format!("unix:{}", stream.display()),
        format!("unix-dgram:{}", datagram.display()),
        format!("abstract:{name}"),
        format!("socketpair:{}", libc::SOCK_DGRAM),
    ] {
        let e = errno(call(&profile, &plan, &req).await);
        assert_eq!(e, libc_eacces(), "{req}");
    }
    let mut buf = [0u8; 16];
    assert!(log.recv(&mut buf).is_err(), "a datagram left the sandbox");
    for ty in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
        let req = format!("socketpair:{ty}");
        assert_eq!(text(call(&profile, &plan, &req).await), "pair");
    }

    // With the user's consent those with a path work again.
    let access = AgentAccess {
        open_network: false,
        unix_sockets: true,
    };
    let plan = agent_plan(probe(), access);
    let req = format!("unix:{}", stream.display());
    assert_eq!(text(call(&profile, &plan, &req).await), "connected");
    if plan.scopes {
        let e = errno(call(&profile, &plan, &format!("abstract:{name}")).await);
        assert!([1, 111].contains(&e), "abstract sockets stay closed: {e}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_started_by_root_holds_no_capabilities() {
    let Some(plan) = host_plan() else { return };
    let project = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    let out = call(&profile, &plan, "caps").await.expect("caps probe");
    let text = String::from_utf8_lossy(&out).into_owned();
    // Effective, permitted, inheritable and ambient sets are empty (the
    // bounding set can only be emptied by a process that had CAP_SETPCAP).
    assert!(
        text.starts_with("eff=0 prm=0 inh=0 ") && text.ends_with("amb=0"),
        "expected empty capability sets, got {text}"
    );
}

/// The degraded mode: no Landlock. Nothing confines the filesystem — and
/// the plan says so — while the socket filter still applies.
#[tokio::test(flavor = "multi_thread")]
async fn landlock_unavailable_runs_degraded_with_the_remaining_layers() {
    let host = HostSupport {
        platform: Platform::Linux,
        landlock_abi: None,
        user_namespaces: false,
        net_namespace: false,
        nproc_per_namespace: false,
        seccomp: probe().seccomp,
        bubblewrap: None,
        bubblewrap_runs: None,
        sandbox_exec: None,
    };
    let plan = agent_plan(&host, AgentAccess::default());
    assert!(matches!(
        plan.filesystem,
        AgentFilesystem::NotConfined { .. }
    ));
    assert!(plan.is_degraded());
    assert!(plan.describe().contains("NO filesystem allowlist"));

    let project = dir();
    let outside = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    // Not confined: the write outside the project succeeds. This is what the
    // warning printed by `entangle agent run` is about.
    let target = outside.path().join("unconfined.txt");
    call(&profile, &plan, &format!("write:{}=x", target.display()))
        .await
        .expect("without Landlock the filesystem is not confined");
    assert!(target.exists());
    if plan.seccomp {
        let e = errno(call(&profile, &plan, "raw").await);
        assert_eq!(e, libc_eacces(), "the socket filter still applies");
    }
}

/// On other platforms a session with an open network engages nothing and
/// leaves the command untouched.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_that_engages_nothing_changes_nothing() {
    let host = HostSupport {
        platform: Platform::MacOs,
        landlock_abi: None,
        user_namespaces: false,
        net_namespace: false,
        nproc_per_namespace: false,
        seccomp: false,
        bubblewrap: None,
        bubblewrap_runs: None,
        sandbox_exec: None,
    };
    let access = AgentAccess {
        open_network: true,
        unix_sockets: false,
    };
    let plan = agent_plan(&host, access);
    assert!(!plan.engages_anything());
    let project = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    let out = call(&profile, &plan, "echo:hi").await.unwrap();
    assert_eq!(out, b"hi");
}

/// The process that counts the CPU time of a session runs as the same user. An
/// agent can change its own limits and not those of that process.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_cannot_change_the_limits_of_another_process() {
    let plan = agent_plan(probe(), AgentAccess::default());
    if !plan.seccomp {
        eprintln!("skipping: no seccomp on this host ({})", plan.describe());
        return;
    }
    let mut victim = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let limits = || std::fs::read_to_string(format!("/proc/{}/limits", victim.id())).unwrap();
    let before = limits();
    let project = dir();
    let profile = AgentProfile::new(testchild(), project.path());
    let other = call(&profile, &plan, &format!("prlimit:{}", victim.id())).await;
    let own = call(&profile, &plan, "prlimit:0").await;
    let after = limits();
    victim.kill().unwrap();
    victim.wait().unwrap();
    assert_eq!(after, before);
    assert_eq!(errno(other), libc::EPERM);
    assert_eq!(text(own), "set");
}

#[test]
fn a_missing_project_directory_fails_before_spawn() {
    let access = AgentAccess {
        open_network: true,
        unix_sockets: false,
    };
    let Some(plan) = host_plan_with(access) else {
        return;
    };
    let profile = AgentProfile::new(testchild(), Path::new("/no/such/project/dir"));
    let mut cmd = std::process::Command::new(testchild());
    let err = confine_agent_command(&mut cmd, &profile, &plan, None, None).unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0682"), "{err}");
}

fn libc_eacces() -> i32 {
    13
}
