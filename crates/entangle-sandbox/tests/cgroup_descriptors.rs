//! A process that runs out of file descriptors. In a file of its own, because
//! the limit holds for the whole test process.
#![cfg(target_os = "linux")]

use entangle_sandbox::{GroupLimits, GroupParent};

#[path = "../../../tests/support/cgroup.rs"]
mod support;

/// With no descriptor left a group can still be killed and removed, and no new
/// one is made.
#[test]
fn a_group_never_needs_a_new_descriptor_to_be_removed() {
    let Some(test) = support::Delegated::new() else {
        return;
    };
    let parent = GroupParent::open(&test.dir).unwrap();
    let group = parent.create(&GroupLimits::default()).unwrap();
    let mut sleeper = std::process::Command::new("/bin/sleep")
        .arg("300")
        .spawn()
        .unwrap();
    let name = &test.groups()[0];
    std::fs::write(
        test.dir.join(name).join("cgroup.procs"),
        sleeper.id().to_string(),
    )
    .unwrap();

    let limit = libc::rlimit {
        rlim_cur: 64,
        rlim_max: 64,
    };
    // SAFETY: a valid in-pointer.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    let mut open = Vec::new();
    while let Ok(f) = std::fs::File::open("/dev/null") {
        open.push(f);
    }
    let err = parent
        .create(&GroupLimits::default())
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("ENTANGLE-E0969"), "{err}");
    group.kill();
    sleeper.wait().unwrap();
    drop(group);
    open.clear();
    assert!(test.groups().is_empty(), "{:?}", test.groups());
}
