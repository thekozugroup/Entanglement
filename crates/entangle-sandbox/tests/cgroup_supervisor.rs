//! Invocations in a control group of their own: what the group ends, which
//! limit the error names, and what stays behind.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;

use entangle_sandbox::{
    plan, probe, sandboxed_command_with, GroupLimits, GroupParent, InvocationGroup, InvokeLimits,
    Mechanism, Policy, SandboxProfile, Supervisor, SupervisorError,
};

#[path = "../../../tests/support/cgroup.rs"]
mod support;
use support::{eventually, processes, Delegated};

fn profile() -> SandboxProfile {
    SandboxProfile::new(PathBuf::from(env!(
        "CARGO_BIN_EXE_entangle-sandbox-testchild"
    )))
}

fn group(parent: &Arc<GroupParent>, cpu: Option<u64>) -> InvocationGroup {
    parent
        .create(&GroupLimits {
            cpu_time_secs: cpu,
            ..GroupLimits::default()
        })
        .unwrap()
}

async fn call(
    profile: &SandboxProfile,
    group: InvocationGroup,
    req: &str,
) -> Result<Vec<u8>, SupervisorError> {
    let plan = plan(profile, probe(), Policy::default()).unwrap();
    let entry = group.entry().unwrap();
    let cmd = sandboxed_command_with(profile, &plan, None, Some(entry)).unwrap();
    Supervisor::new("testchild", InvokeLimits::default())
        .invoke_in(cmd, req.as_bytes(), Some(group))
        .await
}

/// Two processes that share their second, and one that uses all of it, which
/// the kernel ends at `RLIMIT_CPU` before the supervisor looks at the group,
/// also in the middle of its answer.
#[tokio::test(flavor = "multi_thread")]
async fn used_up_cpu_time_is_named_as_the_reason() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    let mut profile = profile();
    profile.limits.cpu_time_secs = Some(1);
    for busy in ["spin:2", "spin:1", "half:spin:1"] {
        let err = call(&profile, group(&parent, Some(1)), busy)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SupervisorError::CpuTime { limit_secs: 1 }),
            "{busy}: {err}"
        );
        assert!(test.groups().is_empty(), "{:?}", test.groups());
    }
}

/// The group does not change an answer, or another failure.
#[tokio::test(flavor = "multi_thread")]
async fn other_ends_stay_what_they_are() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    let out = call(&profile(), group(&parent, Some(60)), "echo:hello").await;
    assert_eq!(out.unwrap(), b"hello");
    let err = call(&profile(), group(&parent, Some(60)), "exit:3")
        .await
        .unwrap_err();
    assert!(matches!(err, SupervisorError::NoResponse { .. }), "{err}");
    let err = call(&profile(), group(&parent, Some(60)), "half:exit:3")
        .await
        .unwrap_err();
    assert!(matches!(err, SupervisorError::Protocol(_)), "{err}");
    assert!(test.groups().is_empty(), "{:?}", test.groups());
}

/// A child that cannot enter its group is not started.
#[tokio::test(flavor = "multi_thread")]
async fn a_child_without_its_group_never_runs() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    let scope = tempfile::tempdir().unwrap();
    let profile = profile().read_write(scope.path());
    let group = group(&parent, None);
    let plan = plan(&profile, probe(), Policy::default()).unwrap();
    let entry = group.entry().unwrap();
    std::fs::remove_dir(test.dir.join(&test.groups()[0])).unwrap();
    let cmd = sandboxed_command_with(&profile, &plan, None, Some(entry)).unwrap();
    let file = scope.path().join("ran");
    let err = Supervisor::new("testchild", InvokeLimits::default())
        .invoke_in(
            cmd,
            format!("write:{}=x", file.display()).as_bytes(),
            Some(group),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SupervisorError::Spawn(_)), "{err}");
    assert!(!file.exists());
}

/// The child cannot change its group, and holds no descriptor of it. Outside,
/// it is the first that the kernel ends when memory runs out.
#[tokio::test(flavor = "multi_thread")]
async fn the_child_cannot_reach_its_group() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    // bubblewrap does not show the files at all.
    let denied = match plan(&profile(), probe(), Policy::default())
        .unwrap()
        .mechanism
    {
        Mechanism::Bubblewrap { .. } => "errno=2 ",
        _ => "errno=13 ",
    };
    for file in ["cgroup.procs", "cgroup.subtree_control"] {
        let req = format!("write:{}=0", test.dir.join(file).display());
        let err = call(&profile(), group(&parent, None), &req)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains(denied), "{file}: {err}");
    }
    let fds = call(&profile(), group(&parent, None), "fds").await.unwrap();
    assert_eq!(fds, b"", "{}", String::from_utf8_lossy(&fds));

    let running = tokio::spawn({
        let group = group(&parent, None);
        async move { call(&profile(), group, "sleep:300000").await }
    });
    let dir = test.dir.join(&test.groups()[0]);
    eventually("the child runs its program", || {
        // Under bubblewrap the group also has the processes of `bwrap`.
        processes(&dir).iter().any(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|name| name.starts_with("entangle-sandbo"))
                && std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
                    .is_ok_and(|score| score.trim() == "1000")
        })
    });
    // Cancelled: the group ends without anybody waiting for it.
    running.abort();
    let _ = running.await;
    eventually("the processes are gone", || processes(&dir).is_empty());
    // The next invocation removes what was still busy.
    eventually("the group is removed", || {
        drop(group(&parent, None));
        test.groups().is_empty()
    });
}

/// Needs the memory controller: a plugin whose processes together exceed the
/// limit gets that as its error.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_over_its_memory_limit_gets_that_error() {
    use entangle_sandbox::cgroup::{discover, CgroupState};
    let parent = match discover() {
        CgroupState::Ready(parent) if parent.controllers().memory => parent,
        other => return support::skip(&format!("no memory controller: {other:?}")),
    };
    let group = parent
        .create(&GroupLimits {
            memory_bytes: Some(64 << 20),
            oom_kill_all: true,
            ..GroupLimits::default()
        })
        .unwrap();
    let err = call(&profile(), group, "memory:2:48").await.unwrap_err();
    assert!(
        matches!(err, SupervisorError::Memory { limit_bytes } if limit_bytes == 64 << 20),
        "{err}"
    );
}
