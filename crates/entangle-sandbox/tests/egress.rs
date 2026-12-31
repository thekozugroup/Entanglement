//! A native plugin with a scoped network, run for real: it reaches the
//! granted destination through the proxy and nothing without it.
//!
//! The "public host" is a server on this host's loopback interface: the tests
//! tell the proxy to take `127.0.0.1` for a public address. Before a test
//! shows that something fails in the sandbox it shows that it works with an
//! open network, so it cannot pass only because the machine has no network.
#![cfg(target_os = "linux")]

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use entangle_sandbox::egress::{self, EgressHost, EgressOptions};
use entangle_sandbox::net::{classify, AddrClass};
use entangle_sandbox::{
    plan, probe, sandboxed_command, sandboxed_command_with, EgressEnforcement, EgressMode,
    EgressScope, HostSupport, InvokeLimits, Network, NetworkIsolation, Plan, Policy, SandboxError,
    SandboxProfile, Supervisor, SupervisorError,
};

const STRICT: Policy = Policy {
    allow_unsandboxed: false,
};
const OPT_OUT: Policy = Policy {
    allow_unsandboxed: true,
};

fn profile() -> SandboxProfile {
    SandboxProfile::new(PathBuf::from(env!(
        "CARGO_BIN_EXE_entangle-sandbox-testchild"
    )))
}

/// `true` when this host has every layer that a scoped network needs. With
/// `ENTANGLE_REQUIRE_NETNS_TESTS=1` (CI) a missing one is a failure.
fn supported() -> bool {
    let host = probe();
    let ok = host.net_namespace && host.landlock_abi.is_some() && host.seccomp;
    if !ok {
        assert!(
            std::env::var("ENTANGLE_REQUIRE_NETNS_TESTS").map_or(true, |v| v != "1"),
            "ENTANGLE_REQUIRE_NETNS_TESTS=1, but this host cannot run the tests: {}",
            host.describe()
        );
        eprintln!("skipping: {}", host.describe());
    }
    ok
}

fn loopback_is_public(ip: IpAddr) -> AddrClass {
    match classify(ip) {
        AddrClass::Loopback => AddrClass::Wan,
        class => class,
    }
}

fn never_own(_: SocketAddr) -> bool {
    false
}

fn options(hosts: &[&str]) -> EgressOptions {
    let scope = EgressScope {
        lan: false,
        hosts: hosts
            .iter()
            .map(|h| EgressHost::public(h.parse().unwrap()))
            .collect(),
    };
    EgressOptions::new("testchild", scope).with_test_rules(
        loopback_is_public,
        never_own,
        Arc::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])),
    )
}

async fn invoke(cmd: std::process::Command, req: &str) -> Result<Vec<u8>, SupervisorError> {
    Supervisor::new("testchild", InvokeLimits::default())
        .invoke(cmd, req.as_bytes())
        .await
}

/// Run one request with a scoped network under `plan`.
async fn scoped(
    plan: &Plan,
    options: EgressOptions,
    req: &str,
) -> (Result<Vec<u8>, SupervisorError>, egress::Refusals) {
    let NetworkIsolation::Scoped(enforcement) = plan.network else {
        panic!("not a scoped plan: {}", plan.describe());
    };
    let mode = enforcement.mode().unwrap();
    let (proxy, child) = egress::start(options, mode).unwrap();
    let profile = profile().network(Network::Scoped);
    let cmd = sandboxed_command_with(&profile, plan, Some(child), None).unwrap();
    let result = invoke(cmd, req).await;
    (result, proxy.refusals())
}

fn text(r: Result<Vec<u8>, SupervisorError>) -> String {
    match r {
        Ok(out) => String::from_utf8(out).unwrap(),
        Err(SupervisorError::PluginError(msg)) => msg,
        Err(other) => panic!("{other}"),
    }
}

fn errno(r: Result<Vec<u8>, SupervisorError>) -> i32 {
    let text = text(r);
    text.strip_prefix("errno=")
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("expected a denial, got {text:?}"))
}

/// An echo server on `127.0.0.1`, for TCP and (discarding) UDP.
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

#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_plugin_reaches_the_granted_destination_and_no_other() {
    if !supported() {
        return;
    }
    let addr = server().await;
    let granted = format!("good.example:{}", addr.port());
    let plan = plan(&profile().network(Network::Scoped), probe(), STRICT).unwrap();
    assert_eq!(
        plan.network,
        NetworkIsolation::Scoped(EgressEnforcement::Namespace)
    );
    let run = |req: String| {
        let (plan, options) = (plan.clone(), options(&[&granted]));
        async move { scoped(&plan, options, &req).await }
    };

    let (r, refusals) = run(format!("proxy:{granted}")).await;
    assert_eq!(text(r), "echoed");
    assert_eq!(refusals.total, 0);
    let (r, refusals) = run("proxy:evil.example:443".into()).await;
    let answer = text(r);
    assert!(answer.starts_with("status=403 ENTANGLE-E0676"), "{answer}");
    assert_eq!(refusals.entries[0].destination, "evil.example:443");

    // Directly: the same server, which an open network reaches.
    let open = profile().network(Network::Open);
    let open_plan = entangle_sandbox::plan(&open, probe(), STRICT).unwrap();
    for (req, want) in [
        (format!("connect:{addr}"), "connected"),
        (format!("udp:{addr}"), "sent"),
    ] {
        let cmd = sandboxed_command(&open, &open_plan).unwrap();
        assert_eq!(text(invoke(cmd, &req).await), want, "with an open network");
        let e = errno(run(req.clone()).await.0);
        assert!(
            [libc::EACCES, libc::ECONNREFUSED, libc::ENETUNREACH].contains(&e),
            "{req}: errno {e}"
        );
    }
    // Neither a listener nor a socket that Landlock's rules do not cover.
    if plan.landlock_net {
        assert_eq!(errno(run("bind:127.0.0.1:0".into()).await.0), libc::EACCES);
    }
    assert_eq!(errno(run("mptcp".into()).await.0), libc::EACCES);
    let fast_open = errno(run(format!("fastopen:{addr}")).await.0);
    assert_eq!(fast_open, libc::EOPNOTSUPP);

    // The sandbox around it is the usual one.
    assert_eq!(text(run("fds".into()).await.0), "", "inherited descriptors");
    let caps = text(run("caps".into()).await.0);
    assert!(caps.starts_with("eff=0 prm=0 inh=0 bnd=0 "), "{caps}");
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("daemon.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let e = errno(run(format!("unix:{}", sock.display())).await.0);
    assert_eq!(e, libc::EACCES);
}

/// The daemon can have more descriptors open than a plugin may have, and the
/// child holds them all until it executes the program.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_starts_while_many_descriptors_are_open() {
    if !supported() {
        return;
    }
    let limit = profile().limits.open_files.expect("a limit by default");
    let held: Vec<_> = (0..limit + 40)
        .map(|_| std::fs::File::open("/dev/null").unwrap())
        .collect();
    let plan = |network| plan(&profile().network(network), probe(), STRICT).unwrap();
    let closed = sandboxed_command(&profile(), &plan(Network::None)).unwrap();
    assert_eq!(text(invoke(closed, "nofile").await), limit.to_string());
    let (r, _) = scoped(&plan(Network::Scoped), options(&[]), "nofile").await;
    assert_eq!(text(r), limit.to_string());
    drop(held);
}

/// Where only Landlock's port rules are left, a plugin runs only if the
/// operator allowed it, and then the rules do apply.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_namespace_the_port_rules_apply() {
    let host = HostSupport {
        user_namespaces: false,
        net_namespace: false,
        ..probe().clone()
    };
    if host.landlock_abi.is_none_or(|abi| abi < 4) || !host.seccomp {
        eprintln!("skipping: {}", host.describe());
        return;
    }
    let p = profile().network(Network::Scoped);
    let err = plan(&p, &host, STRICT).unwrap_err();
    assert!(
        matches!(err, SandboxError::NetworkScopeUnavailable { .. }),
        "{err}"
    );
    let plan = plan(&p, &host, OPT_OUT).unwrap();
    assert_eq!(
        plan.network,
        NetworkIsolation::Scoped(EgressEnforcement::LandlockPort)
    );

    let addr = server().await;
    let granted = format!("good.example:{}", addr.port());
    let run = |req: String| {
        let (plan, options) = (plan.clone(), options(&[&granted]));
        async move { scoped(&plan, options, &req).await.0 }
    };
    assert_eq!(text(run(format!("proxy:{granted}")).await), "echoed");
    for req in [
        format!("connect:{addr}"),
        format!("udp:{addr}"),
        "mptcp".to_owned(),
        "bind:127.0.0.1:0".to_owned(),
    ] {
        assert_eq!(errno(run(req.clone()).await), libc::EACCES, "{req}");
    }
    // Refused by the filter, whatever Landlock says about it.
    let fast_open = errno(run(format!("fastopen:{addr}")).await);
    assert_eq!(fast_open, libc::EOPNOTSUPP);
}

/// A forgotten or wrong proxy never opens the network.
#[tokio::test]
async fn a_proxy_that_does_not_fit_the_plan_is_refused() {
    let scoped_profile = profile().network(Network::Scoped);
    let scoped_plan = |enforcement| Plan {
        network: NetworkIsolation::Scoped(enforcement),
        ..plan(&profile(), probe(), STRICT).unwrap()
    };
    let open_plan = plan(&profile().network(Network::Open), probe(), STRICT).unwrap();
    let closed_plan = plan(&profile(), probe(), STRICT).unwrap();
    let start = |mode| Some(egress::start(options(&[]), mode).unwrap().1);
    let in_namespace = scoped_plan(EgressEnforcement::Namespace);
    let on_host = scoped_plan(EgressEnforcement::LandlockPort);
    let cases = [
        (&scoped_profile, &in_namespace, None),
        (
            &scoped_profile,
            &in_namespace,
            start(EgressMode::HostLoopback),
        ),
        (&scoped_profile, &on_host, start(EgressMode::Namespace)),
        (&scoped_profile, &open_plan, None),
        (&scoped_profile, &open_plan, start(EgressMode::Namespace)),
        (&profile(), &closed_plan, start(EgressMode::Namespace)),
        (&profile(), &in_namespace, start(EgressMode::Namespace)),
    ];
    for (profile, plan, egress) in cases {
        let what = format!("{:?} {:?} {egress:?}", profile.network, plan.network);
        let err = sandboxed_command_with(profile, plan, egress, None)
            .expect_err(&what)
            .to_string();
        assert!(err.starts_with("ENTANGLE-E0673"), "{what}: {err}");
    }
    let err = sandboxed_command(&scoped_profile, &in_namespace).unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0673"), "{err}");
}
