//! On a real cgroup v2 file system where a test can have one, see
//! `tests/support/cgroup.rs`.

use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};

use super::super::CgroupState;
use super::*;

#[path = "../../../../../tests/support/cgroup.rs"]
mod support;
use support::{eventually, processes, Delegated};

const NO_LIMITS: GroupLimits = GroupLimits {
    memory_bytes: None,
    max_processes: None,
    cpu_time_secs: None,
    oom_kill_all: false,
};

/// A shell script that runs in `group`.
fn script(group: &InvocationGroup, script: &str) -> Command {
    let entry = group.entry().unwrap();
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c").arg(script).stdin(Stdio::null());
    // SAFETY: `join` is async-signal-safe.
    unsafe { cmd.pre_exec(move || entry.join()) };
    cmd
}

/// A child of a group gets the default action back, whatever this process does.
/// Needs no group: a plain file takes the place of `cgroup.procs`.
#[test]
fn a_child_does_not_inherit_the_ignored_sigttou() {
    // SAFETY: as in `ignore_sigttou`, which needs a group.
    unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
    let ignored = |cmd: &mut Command| {
        let out = cmd.args(["SigIgn", "/proc/self/status"]).output().unwrap();
        let line = String::from_utf8(out.stdout).unwrap();
        let mask = line.trim().strip_prefix("SigIgn:").unwrap().trim();
        u64::from_str_radix(mask, 16).unwrap() & (1 << (libc::SIGTTOU - 1)) != 0
    };
    assert!(ignored(&mut Command::new("grep")));
    let entry = GroupEntry {
        procs: OpenOptions::new().write(true).open("/dev/null").unwrap(),
    };
    let mut child = Command::new("grep");
    // SAFETY: `join` is async-signal-safe.
    unsafe { child.pre_exec(move || entry.join()) };
    assert!(!ignored(&mut child));
}

fn dir_of(group: &InvocationGroup) -> PathBuf {
    group.files().dir.clone()
}

#[tokio::test]
async fn a_child_enters_the_group_and_this_process_stays() {
    let Some(test) = Delegated::new() else { return };
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let parent = GroupParent::open(&test.dir).unwrap();
    let group = parent.create(&NO_LIMITS).unwrap();
    let dir = dir_of(&group);
    let out = script(&group, "cat /proc/self/cgroup").output().unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    let name = dir.file_name().unwrap().to_str().unwrap();
    assert!(out.trim_end().ends_with(name), "{out}");
    assert_eq!(std::fs::read_to_string("/proc/self/cgroup").unwrap(), own);
    group.close().await;
    assert!(!dir.exists());
    assert!(test.groups().is_empty(), "{:?}", test.groups());
}

/// Every way to end an invocation reaches a process that left the process
/// group and the session of the plugin.
#[tokio::test]
async fn no_process_outlives_the_group() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    for way in ["kill", "close", "drop"] {
        let group = parent.create(&NO_LIMITS).unwrap();
        let dir = dir_of(&group);
        let mut child = script(&group, "setsid sleep 300 & wait").spawn().unwrap();
        eventually("the grandchild runs", || processes(&dir).len() >= 2);
        match way {
            "kill" => {
                group.kill();
                eventually("the group is empty", || processes(&dir).is_empty());
                group.close().await;
            }
            "close" => group.close().await,
            _ => {
                drop(group);
                eventually("the group is gone", || {
                    parent.retry_leftovers(1);
                    !dir.exists()
                });
            }
        }
        assert!(!dir.exists(), "{way}");
        child.wait().unwrap();
    }
}

/// Another process can count, end and remove a group that it finds by its path.
#[tokio::test]
async fn an_existing_group_is_opened_by_its_path() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    let group = parent.create(&NO_LIMITS).unwrap();
    let dir = group.dir().to_path_buf();
    let mut child = script(&group, "while :; do :; done").spawn().unwrap();
    let opened = InvocationGroup::open(&dir, Some(1)).unwrap();
    opened.cpu_exceeded().await.unwrap();
    opened.close().await;
    child.wait().unwrap();
    assert!(!dir.exists());
    let gone = InvocationGroup::open(&dir, None).unwrap_err();
    assert!(gone.to_string().contains("ENTANGLE-E0969"), "{gone}");
    // Its owner finds it removed.
    group.close().await;
}

/// A group that is still busy when its owner drops it is removed later, also
/// if somebody made a group in it.
#[test]
fn a_group_that_stays_busy_is_removed_later() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    let group = parent.create(&NO_LIMITS).unwrap();
    let dir = dir_of(&group);
    std::fs::create_dir_all(dir.join("inner/deeper")).unwrap();
    let mut child = script(
        &group,
        &format!(
            "echo $$ > {}/inner/deeper/cgroup.procs; exec sleep 300",
            dir.display()
        ),
    )
    .spawn()
    .unwrap();
    eventually("the child moved", || {
        processes(&dir.join("inner/deeper")).len() == 1
    });
    drop(group);
    assert_eq!(parent.leftovers().len(), 1);
    child.wait().unwrap();
    eventually("the next invocations removed it", || {
        drop(parent.create(&NO_LIMITS).unwrap());
        !dir.exists() && parent.leftovers().is_empty()
    });
}

#[test]
fn too_many_leftovers_refuse_a_new_group() {
    let dir = tempfile::tempdir().unwrap();
    let parent = Arc::new(GroupParent::new(dir.path(), Controllers::default()));
    // A directory with a file in it cannot be removed.
    std::fs::write(dir.path().join("file"), "").unwrap();
    for _ in 0..MAX_LEFTOVERS {
        parent.leftovers().push(Leftover {
            dir: dir.path().to_path_buf(),
            kill: File::create(dir.path().join("kill")).unwrap(),
        });
    }
    let err = parent.create(&NO_LIMITS).unwrap_err().to_string();
    assert!(err.starts_with("ENTANGLE-E0969"), "{err}");
    assert!(err.contains("128 groups"), "{err}");
}

/// Many invocations that end at once leave more groups than one call tries.
#[test]
fn leftovers_that_can_be_removed_refuse_nothing() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    for _ in 0..MAX_LEFTOVERS + 2 * LEFTOVERS_PER_CREATE {
        let files = parent.make(&NO_LIMITS).unwrap();
        parent.leftovers().push(Leftover {
            dir: files.dir,
            kill: files.kill,
        });
    }
    let group = parent.create(&NO_LIMITS).unwrap();
    let name = dir_of(&group).file_name().unwrap().to_owned();
    assert_eq!(test.groups(), [name.into_string().unwrap()]);
}

/// The group belongs to the user that the invocations run as, and permissions
/// that one of them took away do not stop the next.
#[test]
fn changed_permissions_are_set_back() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    let procs = test.dir.join("cgroup.procs");
    let before = [&test.dir, &procs].map(|p| mode(p).unwrap());
    for path in [&procs, &test.dir] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    // Root can go around permissions, so the thread gives that up. Only the
    // thread has other capabilities then.
    let entered = std::thread::spawn({
        let parent = Arc::clone(&parent);
        move || {
            // SAFETY: changes only this thread, which ends.
            unsafe { crate::linux::caps::drop_all() }.unwrap();
            let group = parent.create(&NO_LIMITS).unwrap();
            let status = script(&group, "true").status();
            status.unwrap().success()
        }
    })
    .join()
    .unwrap();
    assert!(entered);
    assert_eq!([&test.dir, &procs].map(|p| mode(p).unwrap()), before);
}

/// A limit that cannot be set refuses the invocation, and nothing stays
/// behind: here the parent counts on controllers that this group lacks.
#[test]
fn a_missing_control_file_leaves_no_group() {
    let Some(test) = Delegated::new() else { return };
    let limits = GroupLimits {
        max_processes: Some(4),
        memory_bytes: Some(1 << 30),
        ..NO_LIMITS
    };
    for (pids, memory, file) in [(true, false, "pids.max"), (false, true, "memory.events")] {
        let controllers = Controllers {
            pids,
            memory,
            swap: false,
        };
        let parent = Arc::new(GroupParent::new(&test.dir, controllers));
        let err = parent.create(&limits).unwrap_err().to_string();
        assert!(
            err.starts_with("ENTANGLE-E0969") && err.contains(file),
            "{err}"
        );
        assert!(test.groups().is_empty(), "{:?}", test.groups());
    }
    // On another file system no control file exists.
    let dir = tempfile::tempdir().unwrap();
    let parent = Arc::new(GroupParent::new(dir.path(), Controllers::default()));
    let err = parent.create(&NO_LIMITS).unwrap_err().to_string();
    assert!(err.contains("cgroup.kill"), "{err}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// Without the mark a group is not ours, also not for root, who owns it.
#[test]
fn only_a_delegated_group_is_used() {
    let Some(test) = Delegated::new() else { return };
    let plain = test.dir.join("plain");
    std::fs::create_dir(&plain).unwrap();
    let err = GroupParent::open(&plain).unwrap_err();
    assert!(err.contains("is not delegated"), "{err}");
    assert!(support::mark(&plain));
    GroupParent::open(&plain).unwrap();

    // One that has processes cannot give controllers to its children.
    let mut sleeper = Command::new("/bin/sleep").arg("300").spawn().unwrap();
    std::fs::write(plain.join("cgroup.procs"), sleeper.id().to_string()).unwrap();
    let err = GroupParent::open(&plain).unwrap_err();
    assert!(err.contains("contains processes"), "{err}");
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();

    // One of another user.
    // SAFETY: cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        std::os::unix::fs::chown(plain.join("cgroup.procs"), Some(65533), None).unwrap();
        let err = GroupParent::open(&plain).unwrap_err();
        assert!(err.contains("does not belong"), "{err}");
    }
    let err = GroupParent::open(Path::new("/tmp")).unwrap_err();
    assert!(err.contains("not a group of cgroup v2"), "{err}");
}

/// The start removes the groups of dead processes with whatever runs in them,
/// and nothing else.
#[test]
fn only_groups_of_dead_owners_are_swept() {
    let Some(test) = Delegated::new() else { return };
    let me = Owner::this_process().unwrap();
    let parent = GroupParent::open(&test.dir).unwrap();

    let mut gone = Command::new("/bin/true").spawn().unwrap();
    gone.wait().unwrap();
    let dead = format!("entangle.{}.{}.1.0", gone.id(), me.namespace);
    // The number of a dead process that a new process has now.
    let reused = format!("entangle.{}.{}.{}.0", me.pid, me.namespace, me.started + 1);
    let stale = [dead.clone(), reused];
    let stay = [
        format!("entangle.{}.{}.{}.7", me.pid, me.namespace, me.started),
        // Owners that this process cannot see.
        format!("entangle.{}.{}.1.0", gone.id(), me.namespace + 1),
        format!("entangle.{}.{}.1.0", me.pid, me.namespace + 1),
        "daemon".to_owned(),
        "entangle.x.1.1.0".to_owned(),
        format!("{dead}.1"),
    ];
    for name in stale.iter().chain(&stay) {
        std::fs::create_dir(test.dir.join(name)).unwrap();
    }
    let mut left_behind = Command::new("/bin/sleep").arg("300").spawn().unwrap();
    std::fs::write(
        test.dir.join(&dead).join("cgroup.procs"),
        left_behind.id().to_string(),
    )
    .unwrap();

    assert_eq!(parent.sweep_stale(), 2);
    left_behind.wait().unwrap();
    let mut left = test.groups();
    left.sort();
    let mut want = stay.to_vec();
    want.sort();
    assert_eq!(left, want);
    // The start does it.
    std::fs::create_dir(test.dir.join(&dead)).unwrap();
    GroupParent::open(&test.dir).unwrap();
    assert!(!test.dir.join(&dead).exists());
}

/// The count is for all processes together: each of them stays below.
#[tokio::test(flavor = "multi_thread")]
async fn processor_time_is_counted_for_the_whole_group() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    let limits = GroupLimits {
        cpu_time_secs: Some(1),
        ..NO_LIMITS
    };
    let group = parent.create(&limits).unwrap();
    assert!(!group.cpu_used_up());
    let busy = "while :; do :; done";
    // `ulimit -t`: a process that uses the whole second itself ends.
    let mut child = script(&group, &format!("ulimit -t 1; ({busy}) & ({busy}) & wait"))
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(60), group.cpu_exceeded())
        .await
        .expect("noticed")
        .unwrap();
    assert!(group.cpu_used_up());
    assert!(
        !processes(&dir_of(&group)).is_empty(),
        "nobody ended them yet"
    );
    group.close().await;
    child.wait().unwrap();

    // Without a limit nobody waits for one.
    let group = parent.create(&NO_LIMITS).unwrap();
    let r = tokio::time::timeout(Duration::from_millis(50), group.cpu_exceeded()).await;
    assert!(r.is_err() && !group.cpu_used_up());
}

/// A count that cannot be read is an error, not a limit that is never
/// reached.
#[tokio::test]
async fn an_unreadable_count_is_an_error() {
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    let limits = GroupLimits {
        cpu_time_secs: Some(1000),
        ..NO_LIMITS
    };
    let group = parent.create(&limits).unwrap();
    std::fs::remove_dir(dir_of(&group)).unwrap();
    let err = tokio::time::timeout(Duration::from_secs(20), group.cpu_exceeded())
        .await
        .expect("no endless wait")
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("ENTANGLE-E0969"), "{err}");
}

/// The controllers of a unit with `Delegate=pids memory` and
/// `DelegateSubgroup=`. Everywhere else this is skipped.
#[tokio::test(flavor = "multi_thread")]
async fn processes_and_memory_are_limited_for_the_whole_group() {
    let parent = match super::super::discover() {
        CgroupState::Ready(parent) => parent,
        CgroupState::Unavailable(reason) => return support::skip(&reason),
        CgroupState::Off => unreachable!(),
    };
    let on = parent.controllers();
    if !on.pids || !on.memory {
        return support::skip(&format!("the unit has no controllers: {on:?}"));
    }
    let limits = GroupLimits {
        max_processes: Some(5),
        ..NO_LIMITS
    };
    let group = parent.create(&limits).unwrap();
    // The shell itself is one of the five, and it cannot start a sixth.
    let out = script(
        &group,
        "for i in 1 2 3 4; do sleep 300 >/dev/null 2>&1 & done; echo four; sleep 0; echo not here",
    )
    .output()
    .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "four\n");
    group.close().await;

    // Each process stays below the limit, both together do not.
    let limits = GroupLimits {
        memory_bytes: Some(96 << 20),
        oom_kill_all: true,
        ..NO_LIMITS
    };
    let group = parent.create(&limits).unwrap();
    let eat = "head -c 64m /dev/zero | tail -c 64m | sleep 300";
    let status = script(&group, &format!("({eat}) & ({eat}) & wait"))
        .status()
        .unwrap();
    assert!(!status.success(), "{status}");
    assert!(group.oom_kills() > 0);
    group.close().await;
}

#[test]
fn only_the_own_limit_of_the_group_counts_as_its_memory_limit() {
    for (events, want) in [
        (
            "low 0\nhigh 0\nmax 9\noom 2\noom_kill 3\noom_group_kill 1\n",
            3,
        ),
        // The machine ran out of memory, not the group.
        ("max 0\noom 0\noom_kill 1\n", 0),
        ("max 5\noom 0\noom_kill 0\n", 0),
        ("", 0),
    ] {
        assert_eq!(oom_kills_in(events), want, "{events:?}");
    }
}

#[test]
fn names_of_other_things_are_not_owners() {
    assert_eq!(
        Owner::of("entangle.812.4026531836.4711.17"),
        Some(Owner {
            pid: 812,
            namespace: 4_026_531_836,
            started: 4711
        })
    );
    for name in [
        "daemon",
        "entangle.812.5.4711",
        "entangle.812.5.4711.17.1",
        "entangle.812.5.4711.",
        "entangle.+812.5.4711.1",
        "entangle.-1.5.4711.1",
        "entangle.0.5.4711.1",
        "entangle.812.x.4711.1",
        "entangle.99999999999.5.1.1",
        "entangle.1.5.2./",
        "xentangle.812.5.4711.17",
        "..",
    ] {
        assert_eq!(Owner::of(name), None, "{name}");
    }
}

/// Needs no control group.
#[test]
fn an_owner_of_another_pid_namespace_is_never_gone() {
    let me = Owner::this_process().unwrap();
    let mut child = Command::new("/bin/true").spawn().unwrap();
    child.wait().unwrap();
    let dead = libc::pid_t::try_from(child.id()).unwrap();
    for (pid, namespace, started, gone) in [
        (me.pid, me.namespace, me.started, false),
        (me.pid, me.namespace, me.started + 1, true),
        (dead, me.namespace, 1, true),
        (me.pid, me.namespace + 1, me.started + 1, false),
        (dead, me.namespace + 1, 1, false),
    ] {
        let owner = Owner {
            pid,
            namespace,
            started,
        };
        assert_eq!(owner.is_gone(), gone, "{owner:?}");
    }
}

/// The number in the name tells two namespaces apart.
#[test]
fn a_new_pid_namespace_has_another_number() {
    let inside = Command::new("unshare")
        .args(["--user", "--map-current-user", "--pid", "--fork"])
        .args(["--mount-proc", "stat", "-L", "-c", "%i"])
        .arg("/proc/self/ns/pid")
        .output();
    let inside = match inside {
        Ok(out) if out.status.success() => String::from_utf8(out.stdout).unwrap(),
        other => {
            eprintln!("skipping: no PID namespace can be made here: {other:?}");
            return;
        }
    };
    let inside: u64 = inside.trim().parse().unwrap();
    assert_ne!(inside, Owner::this_process().unwrap().namespace);
}

#[test]
fn the_start_time_is_the_one_of_the_process() {
    let me = start_time("self").unwrap();
    assert_eq!(Owner::this_process().unwrap().started, me);
    let mut later = Command::new("/bin/sleep").arg("300").spawn().unwrap();
    assert!(start_time(&later.id().to_string()).unwrap() >= me);
    later.kill().unwrap();
    later.wait().unwrap();
}
