//! A delegated group of cgroup v2 for tests, as systemd would give it to a
//! service. Tests include this file with `#[path]`.
//!
//! It needs a writable cgroup v2 file system, so root or a unit with
//! `Delegate=`. Elsewhere the tests that need it are skipped, unless
//! `ENTANGLE_REQUIRE_CGROUP_TESTS=1` is set.
#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_void, CString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

extern "C" {
    fn setxattr(
        path: *const c_char,
        name: *const c_char,
        value: *const c_void,
        size: usize,
        flags: c_int,
    ) -> c_int;
}

/// Print why a test is skipped, or fail where it must not be.
pub fn skip(reason: &str) {
    assert!(
        std::env::var("ENTANGLE_REQUIRE_CGROUP_TESTS").map_or(true, |v| v != "1"),
        "ENTANGLE_REQUIRE_CGROUP_TESTS=1, but {reason}"
    );
    eprintln!("skipping: {reason}");
}

/// Give `dir` the mark that systemd puts on a unit with `Delegate=`.
pub fn mark(dir: &Path) -> bool {
    let path = CString::new(dir.as_os_str().as_bytes()).unwrap();
    // SAFETY: NUL-terminated strings and one live byte.
    unsafe {
        setxattr(
            path.as_ptr(),
            c"user.delegate".as_ptr(),
            c"1".as_ptr().cast(),
            1,
            0,
        ) == 0
    }
}

/// A group with the mark and without processes. Dropping it ends everything
/// in it.
pub struct Delegated {
    pub dir: PathBuf,
}

impl Delegated {
    /// `None` where this process cannot make groups; the reason is printed.
    pub fn new() -> Option<Self> {
        let made = Self::make();
        if let Err(reason) = &made {
            skip(reason);
        }
        made.ok()
    }

    fn make() -> Result<Self, String> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let mountinfo = read("/proc/self/mountinfo");
        let mount = mountinfo
            .lines()
            .find(|l| l.contains(" - cgroup2 "))
            .and_then(|l| l.split(' ').nth(4))
            .ok_or("cgroup v2 is not mounted")?;
        let own = read("/proc/self/cgroup");
        let own = own.lines().find_map(|l| l.strip_prefix("0::/"));
        // Beside the group of this process, else at the top.
        let beside = own
            .map(|own| Path::new(mount).join(own))
            .and_then(|own| Some(own.parent()?.to_path_buf()))
            .filter(|dir| dir.starts_with(mount));
        let name = format!(
            "entangle-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let mut error = String::new();
        for base in beside.into_iter().chain([PathBuf::from(mount)]) {
            let group = Self {
                dir: base.join(&name),
            };
            match std::fs::create_dir(&group.dir) {
                Ok(()) if mark(&group.dir) => return Ok(group),
                Ok(()) => error = format!("{} cannot be marked", base.display()),
                Err(e) => error = format!("{}: {e}", base.display()),
            }
        }
        Err(format!("no group can be made: {error}"))
    }

    /// The names of the groups in it.
    pub fn groups(&self) -> Vec<String> {
        std::fs::read_dir(&self.dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_type().unwrap().is_dir())
            .map(|e| e.file_name().into_string().unwrap())
            .collect()
    }

    /// A shell command line that runs its arguments as a service with
    /// `DelegateSubgroup=<name>` would run: `sh -c <this> sh <program> ...`.
    pub fn as_service(&self, name: &str) -> String {
        let dir = self.dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        format!("echo $$ > {}/cgroup.procs && exec \"$@\"", dir.display())
    }
}

/// The processes in `group`.
pub fn processes(group: &Path) -> Vec<String> {
    std::fs::read_to_string(group.join("cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Wait until `done` holds; `what` is for the message.
pub fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < end, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn remove(dir: &Path) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)?.flatten() {
        if e.file_type()?.is_dir() {
            remove(&e.path())?;
        }
    }
    std::fs::remove_dir(dir)
}

impl Drop for Delegated {
    fn drop(&mut self) {
        let _ = std::fs::write(self.dir.join("cgroup.kill"), "1");
        for _ in 0..200 {
            if remove(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        eprintln!("cannot remove {}", self.dir.display());
    }
}
