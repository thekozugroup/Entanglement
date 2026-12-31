//! Making, limiting and removing groups.

use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use super::{mounts, Controllers, GroupLimits};
use crate::error::SandboxError;
use crate::linux::fork::in_child;

/// Between two looks at the processor time of a running invocation. The
/// processes can go over the limit by this time on every core.
const CPU_INTERVAL: Duration = Duration::from_millis(250);
/// A group stays busy for a moment after its processes were killed.
const REMOVE_INTERVAL: Duration = Duration::from_millis(5);
const REMOVE_PATIENCE: Duration = Duration::from_millis(500);
/// Groups that could not be removed yet. Each has an open descriptor, so more
/// of them refuse new invocations.
const MAX_LEFTOVERS: usize = 128;
/// How many of them each new invocation tries again.
const LEFTOVERS_PER_CREATE: usize = 16;

fn failed(step: &'static str) -> impl Fn(io::Error) -> SandboxError {
    move |source| SandboxError::Cgroup { step, source }
}

/// Write to a control file that exists. A file is never created, so on
/// anything that is not a cgroup file system this fails.
fn write_control(path: &Path, value: &str) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    // One write: the kernel takes each as a whole value.
    match file.write_at(value.as_bytes(), 0)? {
        n if n == value.len() => Ok(()),
        _ => Err(ErrorKind::WriteZero.into()),
    }
}

/// The number after `key` in a control file of `key value` lines.
fn field(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))?
        .trim()
        .parse()
        .ok()
}

fn read_control(file: &File) -> io::Result<String> {
    let mut buf = [0u8; 4096];
    let n = file.read_at(&mut buf, 0)?;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// `oom_kill` also counts kills because the whole machine ran out of memory;
/// `oom` counts only the times that this group reached its limit.
fn oom_kills_in(events: &str) -> u64 {
    match field(events, "oom") {
        None | Some(0) => 0,
        Some(_) => field(events, "oom_kill").unwrap_or(0),
    }
}

/// When a process started, in clock ticks since boot.
fn start_time(pid: &str) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name of the program is in parentheses and can contain anything. The
    // start time is field 22, the twentieth after it.
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// The name of a group:
/// `entangle.<pid>.<PID namespace>.<start time>.<number>`.
#[derive(Debug, PartialEq, Eq)]
struct Owner {
    pid: libc::pid_t,
    /// The inode of the namespace that `pid` is a number in.
    namespace: u64,
    started: u64,
}

impl Owner {
    fn this_process() -> io::Result<&'static Owner> {
        static OWNER: OnceLock<Owner> = OnceLock::new();
        if let Some(owner) = OWNER.get() {
            return Ok(owner);
        }
        let started = start_time("self")
            .ok_or_else(|| io::Error::other("cannot read the start time of this process"))?;
        let namespace = std::fs::metadata("/proc/self/ns/pid")?.ino();
        // SAFETY: cannot fail.
        let pid = unsafe { libc::getpid() };
        Ok(OWNER.get_or_init(|| Owner {
            pid,
            namespace,
            started,
        }))
    }

    fn of(name: &str) -> Option<Owner> {
        let number = |part: &str| -> Option<u64> {
            let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse().ok())?
        };
        let mut parts = name.strip_prefix("entangle.")?.split('.');
        let pid = number(parts.next()?)?;
        let namespace = number(parts.next()?)?;
        let started = number(parts.next()?)?;
        number(parts.next()?)?;
        if pid == 0 || parts.next().is_some() {
            return None;
        }
        Some(Owner {
            pid: libc::pid_t::try_from(pid).ok()?,
            namespace,
            started,
        })
    }

    /// `true` only when it is certain.
    fn is_gone(&self) -> bool {
        // The number means another process in another PID namespace.
        let Ok(me) = Self::this_process() else {
            return false;
        };
        if self.namespace != me.namespace {
            return false;
        }
        // SAFETY: signal 0 only checks whether the process exists.
        let r = unsafe { libc::kill(self.pid, 0) };
        if r != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return true;
        }
        // `/proc` can be mounted for another PID namespace.
        let own_proc = std::fs::read_link("/proc/self")
            .is_ok_and(|link| link.as_os_str() == me.pid.to_string().as_str());
        own_proc && start_time(&self.pid.to_string()).is_some_and(|t| t != self.started)
    }
}

/// `rmdir`, where a group that is not there is as good as removed.
fn remove_group(dir: &Path) -> io::Result<()> {
    match std::fs::remove_dir(dir) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Remove a group with the groups in it, which only a process that can write
/// to the cgroup file system can have made. Control files cannot be deleted
/// one by one, so this is not `remove_dir_all`.
fn remove_tree(dir: &Path) -> io::Result<()> {
    if remove_group(dir).is_ok() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)?.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            remove_tree(&entry.path())?;
        }
    }
    remove_group(dir)
}

/// [`remove_tree`] again and again, for at most [`REMOVE_PATIENCE`].
fn remove_patiently(dir: &Path) -> io::Result<()> {
    let end = Instant::now() + REMOVE_PATIENCE;
    loop {
        match remove_tree(dir) {
            Err(_) if Instant::now() < end => std::thread::sleep(REMOVE_INTERVAL),
            r => return r,
        }
    }
}

fn has_mark(dir: &Path) -> bool {
    let Ok(path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // systemd sets one or both, depending on its version and on whether it is
    // the system's or the user's manager.
    [c"user.delegate", c"trusted.delegate"]
        .iter()
        .any(|name: &&CStr| {
            let mut value = [0u8; 8];
            // SAFETY: NUL-terminated strings and a live buffer of that size.
            let n = unsafe {
                libc::getxattr(
                    path.as_ptr(),
                    name.as_ptr(),
                    value.as_mut_ptr().cast(),
                    value.len(),
                )
            };
            n == 1 && value[0] == b'1'
        })
}

fn is_cgroup2(dir: &Path) -> bool {
    let Ok(path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: an all-zero statfs is a valid out-buffer.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a valid out-pointer.
    let r = unsafe { libc::statfs(path.as_ptr(), &mut fs) };
    r == 0 && fs.f_type == libc::CGROUP2_SUPER_MAGIC
}

/// See [`super::discover`].
pub(super) fn discover() -> Result<Arc<GroupParent>, String> {
    let mounts = mounts::read_mountinfo().map_err(|e| format!("/proc/self/mountinfo: {e}"))?;
    let cgroup = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("/proc/self/cgroup: {e}"))?;
    let own = mounts::own_group(&mounts, &cgroup)?;
    GroupParent::open(&mounts::candidate(&own, has_mark)?)
}

/// A group that could not be removed yet, with its way to be killed.
#[derive(Debug)]
struct Leftover {
    dir: PathBuf,
    kill: File,
}

/// The delegated group in which the groups of the invocations are made.
#[derive(Debug)]
pub struct GroupParent {
    dir: PathBuf,
    controllers: Controllers,
    /// The permissions that this process needs to make a group and to let a
    /// child enter it, as they were at the start.
    modes: Vec<(PathBuf, u32)>,
    /// Never held together with another lock or across an await.
    leftovers: Mutex<Vec<Leftover>>,
}

fn mode(path: &Path) -> io::Result<u32> {
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o7777)
}

impl GroupParent {
    fn new(dir: &Path, controllers: Controllers) -> Self {
        // The directory first: without it the file cannot be reached.
        let modes = [dir.to_path_buf(), dir.join("cgroup.procs")]
            .into_iter()
            .filter_map(|path| Some((mode(&path).ok()?, path)))
            .map(|(mode, path)| (path, mode))
            .collect();
        Self {
            dir: dir.to_path_buf(),
            controllers,
            modes,
            leftovers: Mutex::default(),
        }
    }

    /// Use the group `dir`: check that it is delegated to this user, switch
    /// the controllers on, try a group, and remove those that dead processes
    /// left there. The error says what is missing.
    pub fn open(dir: &Path) -> Result<Arc<Self>, String> {
        let at = dir.display();
        if !is_cgroup2(dir) {
            return Err(format!("{at} is not a group of cgroup v2"));
        }
        if !has_mark(dir) {
            return Err(format!("{at} is not delegated"));
        }
        // SAFETY: cannot fail.
        let user = unsafe { libc::geteuid() };
        for path in [
            dir.to_path_buf(),
            dir.join("cgroup.procs"),
            dir.join("cgroup.subtree_control"),
        ] {
            let owner = std::fs::metadata(&path).map(|m| m.uid());
            if owner.as_ref().ok() != Some(&user) {
                return Err(format!("{} does not belong to user {user}", path.display()));
            }
        }
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name)).map_err(|e| format!("{at}/{name}: {e}"))
        };
        if !read("cgroup.procs")?.trim().is_empty() {
            return Err(format!("{at} contains processes"));
        }
        // One at a time: a missing one must not take the other away.
        for name in ["pids", "memory"] {
            if read("cgroup.controllers")?
                .split_whitespace()
                .any(|c| c == name)
            {
                let _ = write_control(&dir.join("cgroup.subtree_control"), &format!("+{name}"));
            }
        }
        let on = read("cgroup.subtree_control")?;
        let on = |name| on.split_whitespace().any(|c| c == name);
        let mut parent = Self::new(
            dir,
            Controllers {
                pids: on("pids"),
                memory: on("memory"),
                swap: false,
            },
        );
        parent.controllers.swap = parent.try_group()?;
        parent.sweep_stale();
        Ok(Arc::new(parent))
    }

    /// Make a group, let a child enter it, and remove it again: a security
    /// module or a wrong unit must not make every invocation fail later.
    /// Returns whether swap can be limited.
    fn try_group(&self) -> Result<bool, String> {
        let limits = GroupLimits {
            memory_bytes: Some(64 << 20),
            max_processes: Some(8),
            cpu_time_secs: Some(1),
            oom_kill_all: true,
        };
        let files = self.make(&limits).map_err(|e| e.to_string())?;
        let result = (|| {
            let entry = files.entry().map_err(|e| e.to_string())?;
            // SAFETY: `join` is one system call on an open descriptor.
            let entered = unsafe {
                in_child(|| match entry.join() {
                    Ok(()) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(libc::EIO),
                })
            };
            match entered {
                Some(0) => Ok(files.dir.join("memory.swap.max").exists()),
                Some(errno) => Err(format!(
                    "a child cannot enter a group in {}: {}",
                    self.dir.display(),
                    io::Error::from_raw_os_error(errno)
                )),
                None => Err("cannot start a child to try a group".into()),
            }
        })();
        files.kill();
        remove_patiently(&files.dir)
            .map_err(|e| format!("cannot remove {}: {e}", files.dir.display()))?;
        result
    }

    /// What the groups can limit.
    pub fn controllers(&self) -> Controllers {
        self.controllers
    }

    /// Kill and remove the groups whose owner is gone. Returns how many were
    /// removed.
    pub fn sweep_stale(&self) -> usize {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        let mut removed = 0;
        for entry in entries.flatten() {
            let dir = entry.path();
            let stale = entry.file_type().is_ok_and(|t| t.is_dir())
                && entry
                    .file_name()
                    .to_str()
                    .and_then(Owner::of)
                    .is_some_and(|owner| owner.is_gone());
            if !stale {
                continue;
            }
            match write_control(&dir.join("cgroup.kill"), "1").and_then(|()| remove_patiently(&dir))
            {
                Ok(()) => removed += 1,
                Err(e) => {
                    tracing::warn!(group = %dir.display(), error = %e, "cannot remove a group that an earlier process left behind")
                }
            }
        }
        if removed > 0 {
            tracing::info!(
                removed,
                "removed groups that an earlier process left behind"
            );
        }
        removed
    }

    fn leftovers(&self) -> MutexGuard<'_, Vec<Leftover>> {
        // The list is only a list: a panic elsewhere does not damage it.
        self.leftovers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Try the oldest `count` leftovers again.
    fn retry_leftovers(&self, count: usize) {
        let mut list = self.leftovers();
        let (mut tried, mut failed) = (0, 0);
        list.retain(|left| {
            tried += 1;
            if tried > count {
                return true;
            }
            let _ = left.kill.write_at(b"1", 0);
            let stays = remove_tree(&left.dir).is_err();
            failed += usize::from(stays);
            stays
        });
        // The next call tries others first.
        list.rotate_left(failed);
    }

    /// Set the permissions of the parent back to those of the start. Its files
    /// belong to the user that the invocations run as, so another process can
    /// have changed them.
    fn restore_modes(&self) {
        for (path, want) in &self.modes {
            if mode(path).is_ok_and(|now| now == *want) {
                continue;
            }
            match std::fs::set_permissions(path, std::fs::Permissions::from_mode(*want)) {
                Ok(()) => tracing::warn!(
                    path = %path.display(),
                    "the permissions of the control group had changed and were set back"
                ),
                Err(e) => tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "cannot set the permissions of the control group back"
                ),
            }
        }
    }

    /// Make the group of one invocation. An error means that no group is left
    /// and nothing may be started.
    pub fn create(self: &Arc<Self>, limits: &GroupLimits) -> Result<InvocationGroup, SandboxError> {
        self.restore_modes();
        self.retry_leftovers(LEFTOVERS_PER_CREATE);
        // Many invocations can end at once and leave more groups than one new
        // invocation tries. Only those that really stay count.
        if self.leftovers().len() >= MAX_LEFTOVERS {
            self.retry_leftovers(usize::MAX);
        }
        let left = self.leftovers().len();
        if left >= MAX_LEFTOVERS {
            return Err(failed("remove earlier groups")(io::Error::other(format!(
                "{left} groups could not be removed yet"
            ))));
        }
        Ok(InvocationGroup {
            files: Some(self.make(limits)?),
            limits: limits.clone(),
            parent: Arc::clone(self),
        })
    }

    fn make(&self, limits: &GroupLimits) -> Result<Files, SandboxError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let owner = Owner::this_process().map_err(failed("name the group"))?;
        let dir = self.dir.join(format!(
            "entangle.{}.{}.{}.{}",
            owner.pid,
            owner.namespace,
            owner.started,
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).map_err(failed("make the group"))?;
        let files = self.fill(&dir, limits);
        if files.is_err() {
            // No process can be in it.
            let _ = remove_group(&dir);
        }
        files
    }

    /// Open the control files that are needed until the end, and set the
    /// limits. The files are opened first: a process that has no free
    /// descriptor must not be left with a group that it cannot kill.
    fn fill(&self, dir: &Path, limits: &GroupLimits) -> Result<Files, SandboxError> {
        let files = Files::open(dir, self.controllers.memory)?;
        let set = |name: &str, value: u64| write_control(&dir.join(name), &value.to_string());
        if let (true, Some(n)) = (self.controllers.pids, limits.max_processes) {
            set("pids.max", n).map_err(failed("set pids.max"))?;
        }
        if let (true, Some(bytes)) = (self.controllers.memory, limits.memory_bytes) {
            set("memory.max", bytes).map_err(failed("set memory.max"))?;
            match set("memory.swap.max", 0) {
                // A kernel without swap accounting has no such file.
                Err(e) if e.kind() != ErrorKind::NotFound => {
                    return Err(failed("set memory.swap.max")(e))
                }
                _ => {}
            }
            set("memory.oom.group", u64::from(limits.oom_kill_all))
                .map_err(failed("set memory.oom.group"))?;
        }
        Ok(files)
    }
}

impl Drop for GroupParent {
    fn drop(&mut self) {
        self.retry_leftovers(usize::MAX);
    }
}

/// The directory of a group and its control files that stay open.
#[derive(Debug)]
struct Files {
    dir: PathBuf,
    kill: File,
    cpu: File,
    memory_events: Option<File>,
}

impl Files {
    fn open(dir: &Path, memory: bool) -> Result<Self, SandboxError> {
        let read = |name: &str| File::open(dir.join(name));
        Ok(Self {
            kill: OpenOptions::new()
                .write(true)
                .open(dir.join("cgroup.kill"))
                .map_err(failed("open cgroup.kill (needs Linux 5.14)"))?,
            cpu: read("cpu.stat").map_err(failed("open cpu.stat"))?,
            memory_events: memory
                .then(|| read("memory.events"))
                .transpose()
                .map_err(failed("open memory.events"))?,
            dir: dir.to_path_buf(),
        })
    }

    fn entry(&self) -> Result<GroupEntry, SandboxError> {
        // `std` opens with close-on-exec.
        OpenOptions::new()
            .write(true)
            .open(self.dir.join("cgroup.procs"))
            .map(|procs| GroupEntry { procs })
            .map_err(failed("open cgroup.procs"))
    }

    fn kill(&self) {
        if let Err(e) = self.kill.write_at(b"1", 0) {
            tracing::warn!(group = %self.dir.display(), error = %e, "cannot kill a group");
        }
    }

    fn cpu_usec(&self) -> io::Result<u64> {
        field(&read_control(&self.cpu)?, "usage_usec")
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "no usage_usec in cpu.stat"))
    }
}

/// The group of one invocation. Dropping it ends every process in it and
/// removes it, or leaves that to a later [`GroupParent::create`].
#[derive(Debug)]
pub struct InvocationGroup {
    /// Taken when the group is removed.
    files: Option<Files>,
    limits: GroupLimits,
    parent: Arc<GroupParent>,
}

impl InvocationGroup {
    /// The group in the directory `dir`, which another process made: to count
    /// its processor time up to `cpu_time_secs`, to end it and to remove it. No
    /// limit is set. As with every value of this type, dropping it ends the
    /// processes of the group.
    pub fn open(dir: &Path, cpu_time_secs: Option<u64>) -> Result<Self, SandboxError> {
        Ok(Self {
            files: Some(Files::open(dir, false)?),
            limits: GroupLimits {
                cpu_time_secs,
                ..GroupLimits::default()
            },
            parent: Arc::new(GroupParent::new(
                dir.parent().unwrap_or(dir),
                Controllers::default(),
            )),
        })
    }

    /// Its directory.
    pub fn dir(&self) -> &Path {
        &self.files().dir
    }

    fn files(&self) -> &Files {
        self.files
            .as_ref()
            .expect("only `close` and `drop` take it")
    }

    /// The child's way into the group, for the command that starts it.
    pub fn entry(&self) -> Result<GroupEntry, SandboxError> {
        self.files().entry()
    }

    /// The limits it was made with.
    pub fn limits(&self) -> &GroupLimits {
        &self.limits
    }

    /// End every process in the group, whatever process group or session it
    /// is in.
    pub fn kill(&self) {
        self.files().kill();
    }

    /// Ignore `SIGTTOU` in this process from now on, for a program that shares a
    /// terminal with the group. Which process group is in the foreground, and
    /// whether a write from the background stops the writer (`TOSTOP`), are
    /// settings of the terminal; with this the write goes through.
    /// [`GroupEntry`] gives the child of a group the default action back. Every
    /// other child inherits the setting.
    pub fn ignore_sigttou(&self) {
        // SAFETY: no handler is installed, and the arguments are valid.
        unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
    }

    fn cpu_limit_usec(&self) -> Option<u64> {
        Some(self.limits.cpu_time_secs?.saturating_mul(1_000_000))
    }

    /// Wait until the processes of the group used up their processor time
    /// together (`Ok`), or until that cannot be read any more (`Err`). In both
    /// cases the caller ends the invocation. Without a limit it never returns.
    pub async fn cpu_exceeded(&self) -> Result<(), SandboxError> {
        let Some(limit) = self.cpu_limit_usec() else {
            return std::future::pending().await;
        };
        loop {
            let used = self
                .files()
                .cpu_usec()
                .map_err(failed("read the processor time"))?;
            if used >= limit {
                return Ok(());
            }
            tokio::time::sleep(CPU_INTERVAL).await;
        }
    }

    /// Whether a process that was killed with `SIGKILL` was, by this count,
    /// killed at its processor time: one process can reach the limit of
    /// `RLIMIT_CPU`, which is the same number, before
    /// [`cpu_exceeded`](Self::cpu_exceeded) looks again.
    ///
    /// The kernel counts for `RLIMIT_CPU` in whole clock ticks and for the
    /// group in microseconds. On a busy machine the two differ, so this
    /// accepts a little less than the limit.
    pub fn cpu_used_up(&self) -> bool {
        self.cpu_limit_usec().is_some_and(|limit| {
            let tolerance = 250_000 + limit / 50;
            self.files()
                .cpu_usec()
                .is_ok_and(|used| used.saturating_add(tolerance) >= limit)
        })
    }

    /// How many processes the kernel ended because the group reached its
    /// memory limit.
    pub fn oom_kills(&self) -> u64 {
        self.files()
            .memory_events
            .as_ref()
            .and_then(|f| read_control(f).ok())
            .map_or(0, |events| oom_kills_in(&events))
    }

    /// End every process and remove the group. What cannot be removed in half
    /// a second is left to a later [`GroupParent::create`].
    pub async fn close(mut self) {
        self.kill();
        let end = tokio::time::Instant::now() + REMOVE_PATIENCE;
        // Dropped in between, `drop` does the rest.
        while remove_group(&self.files().dir).is_err() {
            if tokio::time::Instant::now() >= end {
                return;
            }
            tokio::time::sleep(REMOVE_INTERVAL).await;
        }
        self.files = None;
    }
}

impl Drop for InvocationGroup {
    fn drop(&mut self) {
        let Some(files) = self.files.take() else {
            return;
        };
        files.kill();
        if remove_group(&files.dir).is_err() {
            self.parent.leftovers().push(Leftover {
                dir: files.dir,
                kill: files.kill,
            });
        }
    }
}

/// The child's way into a group. The descriptor closes at `exec`.
#[derive(Debug)]
pub struct GroupEntry {
    procs: File,
}

impl GroupEntry {
    /// Move the calling process, a forked child, into the group, and undo
    /// [`InvocationGroup::ignore_sigttou`]. Async-signal-safe.
    pub(crate) fn join(&self) -> io::Result<()> {
        // SAFETY: async-signal-safe, with valid arguments.
        unsafe { libc::signal(libc::SIGTTOU, libc::SIG_DFL) };
        // SAFETY: a live descriptor and one byte; "0" is the writer itself.
        let n = unsafe { libc::write(self.procs.as_raw_fd(), c"0".as_ptr().cast(), 1) };
        match n {
            1 => Ok(()),
            n if n < 0 => Err(io::Error::last_os_error()),
            _ => Err(io::Error::from_raw_os_error(libc::EIO)),
        }
    }
}

#[cfg(test)]
mod tests;
