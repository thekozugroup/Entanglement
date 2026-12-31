//! One daemon per socket and per state directory.
//!
//! `entangled run` takes [`DaemonLock`]s before it reads or changes any state
//! and keeps them until the process ends:
//!
//! - [`DaemonLock::for_socket`] on the socket it will serve;
//! - [`DaemonLock::for_home`] on the default socket path
//!   (`~/.entangle/sock`), which stands for the state directory. With
//!   `--socket` elsewhere the daemon still uses the identity, plugins and
//!   trust files in `~/.entangle`, so it holds this lock too.
//!
//! A lock is an [`entangle_fsutil::FileLock`] of the socket path (the file
//! `<socket>.lock`). A command that must not run beside a daemon takes the
//! same lock.
//!
//! The daemon names itself in the lock files ([`DaemonLock::announce`]), so that
//! whoever finds a lock held can say which daemon that is, also when it does
//! not listen on this socket.
//!
//! The lock is advisory, and a daemon of an earlier version does not take it.
//! Both constructors therefore also connect to the socket: a socket that
//! accepts a connection is in use.

use entangle_fsutil::{lock_path, FileLock};
use std::io::{self, ErrorKind};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::UnixStream;

/// How long to wait for a connection to an existing socket. A connection to a
/// local socket is accepted or refused by the kernel at once.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Why a daemon may not use a socket or a state directory.
#[derive(Debug, thiserror::Error)]
pub enum OwnershipError {
    /// Another process owns the path.
    #[error(
        "ENTANGLE-E0868: {} is in use by {}; this daemon did not start and changed nothing. {}",
        .socket.display(),
        describe_holder(.socket, *.pid, .served.as_deref()),
        remedy(.socket, *.pid, .served.as_deref())
    )]
    InUse {
        /// The socket whose lock is held or that accepts connections.
        socket: PathBuf,
        /// The process that listens on it or that named itself in the lock
        /// file, if its id has a meaning here.
        pid: Option<i32>,
        /// The socket that the daemon serves, if it named itself in the lock
        /// file. It can be another one than `socket`.
        served: Option<PathBuf>,
    },
    /// The lock file cannot be created or locked.
    #[error("ENTANGLE-E0869: cannot lock {}: {source}", lock_path(.socket).display())]
    Lock {
        /// The socket whose lock was asked for.
        socket: PathBuf,
        /// What failed.
        source: io::Error,
    },
    /// Something that is not a socket is at the socket path.
    #[error(
        "ENTANGLE-E0870: refusing to replace {}: existing path is not a socket ({kind:?}); \
         move it away or choose another path with --socket",
        .socket.display()
    )]
    NotASocket {
        /// The socket path.
        socket: PathBuf,
        /// What is there.
        kind: std::fs::FileType,
    },
    /// It is not known whether a daemon listens on the existing socket.
    #[error(
        "ENTANGLE-E0871: cannot tell whether a daemon uses {}: {source}; the socket was left \
         as it is",
        .socket.display()
    )]
    Probe {
        /// The socket path.
        socket: PathBuf,
        /// What failed.
        source: io::Error,
    },
}

impl OwnershipError {
    /// The process that owns the path, for a message to the operator; `None`
    /// if the error is another one than [`OwnershipError::InUse`].
    pub fn holder(&self) -> Option<String> {
        match self {
            Self::InUse {
                socket,
                pid,
                served,
            } => Some(describe_holder(socket, *pid, served.as_deref())),
            _ => None,
        }
    }
}

fn describe_holder(socket: &Path, pid: Option<i32>, served: Option<&Path>) -> String {
    let process = pid.map_or(String::new(), |pid| format!(" (process {pid})"));
    match served {
        Some(served) if served != socket => {
            format!(
                "a running daemon{process} with the socket {}",
                served.display()
            )
        }
        None if pid.is_none() => format!(
            "another process that holds {} (a daemon that is starting or stopping, or an \
             `entangle` command that must not run beside a daemon)",
            lock_path(socket).display()
        ),
        _ => format!("a running daemon{process}"),
    }
}

fn remedy(socket: &Path, pid: Option<i32>, served: Option<&Path>) -> String {
    match pid {
        Some(pid) => format!(
            "To replace that daemon, stop it with its service manager or with `kill {pid}`, \
             then start this one"
        ),
        // Its process id was of no use here.
        None if served.is_some() => {
            "To replace that daemon, stop it where it runs (another container), then start \
             this one"
                .to_owned()
        }
        None => format!(
            "Try again in a few seconds; `lsof {}` shows the process",
            lock_path(socket).display()
        ),
    }
}

/// Proof that this process owns a socket path. Dropping it gives the path up;
/// the daemon keeps it until the process ends.
#[derive(Debug)]
pub struct DaemonLock {
    socket: PathBuf,
    lock: FileLock,
}

impl DaemonLock {
    /// Own `socket`: take its lock, and remove a socket that a dead daemon
    /// left there. The missing parent directory is created with mode `0700`.
    ///
    /// Only a socket that refuses connections is removed. A path that holds
    /// anything else than a socket is refused and left alone.
    pub async fn for_socket(socket: &Path) -> Result<Self, OwnershipError> {
        let lock = Self::take(socket).await?;
        let probe_error = |source| OwnershipError::Probe {
            socket: socket.to_path_buf(),
            source,
        };
        match std::fs::symlink_metadata(socket) {
            // `take` found out that nobody listens on it.
            Ok(meta) if meta.file_type().is_socket() => {
                std::fs::remove_file(socket).map_err(probe_error)?;
            }
            Ok(meta) => {
                return Err(OwnershipError::NotASocket {
                    socket: socket.to_path_buf(),
                    kind: meta.file_type(),
                })
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(probe_error(e)),
        }
        Ok(lock)
    }

    /// Own the state directory of `default_socket` (`~/.entangle/sock`) for a
    /// daemon that serves `served` instead. `None` if both are the same path,
    /// which [`DaemonLock::for_socket`] has locked already.
    pub async fn for_home(
        default_socket: &Path,
        served: &DaemonLock,
    ) -> Result<Option<Self>, OwnershipError> {
        if same_path(default_socket, &served.socket) {
            return Ok(None);
        }
        Self::take(default_socket).await.map(Some)
    }

    /// Write into the lock file that this process is a daemon and serves
    /// `served`. Only a daemon does this; a command that takes the lock for a
    /// moment leaves the file empty.
    pub fn announce(&self, served: &Path) -> io::Result<()> {
        let mut note = format!("{}\n{}\n", std::process::id(), pid_namespace()).into_bytes();
        note.extend_from_slice(std::path::absolute(served)?.as_os_str().as_bytes());
        self.lock.write_note(&note)
    }

    /// The socket path this lock is for.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Take the lock and make sure that nobody listens on an existing socket.
    async fn take(socket: &Path) -> Result<Self, OwnershipError> {
        let lock_error = |source| OwnershipError::Lock {
            socket: socket.to_path_buf(),
            source,
        };
        create_private_parent(socket).map_err(lock_error)?;
        let Some(lock) = FileLock::try_acquire(socket).map_err(lock_error)? else {
            let (noted_pid, served) = read_announcement(socket);
            let listens = match probe(socket).await {
                Ok(Listener::Live(pid)) => pid,
                _ => None,
            };
            return Err(OwnershipError::InUse {
                socket: socket.to_path_buf(),
                pid: listens.or(noted_pid),
                served,
            });
        };
        // What an earlier daemon wrote there does not describe this process.
        lock.write_note(b"").map_err(lock_error)?;
        match probe(socket).await {
            Ok(Listener::None) => Ok(Self {
                socket: socket.to_path_buf(),
                lock,
            }),
            Ok(Listener::Live(pid)) => Err(OwnershipError::InUse {
                socket: socket.to_path_buf(),
                pid,
                served: None,
            }),
            Err(source) => Err(OwnershipError::Probe {
                socket: socket.to_path_buf(),
                source,
            }),
        }
    }
}

/// The longest note that is read. A path has at most 4096 bytes on Linux.
const MAX_NOTE: u64 = 8 * 1024;

/// What [`DaemonLock::announce`] wrote into the lock file of `socket`. The
/// process id is left out if it was written in another container, where the
/// number stands for another process.
fn read_announcement(socket: &Path) -> (Option<i32>, Option<PathBuf>) {
    let note = entangle_fsutil::read_lock_note(socket, MAX_NOTE).unwrap_or_default();
    let mut parts = note.splitn(3, |b| *b == b'\n');
    let mut text = || std::str::from_utf8(parts.next()?).ok();
    let (Some(pid), Some(namespace)) = (text(), text()) else {
        return (None, None);
    };
    let served = parts
        .next()
        .filter(|path| !path.is_empty())
        .map(|path| PathBuf::from(std::ffi::OsString::from_vec(path.to_vec())));
    let pid = pid.parse().ok().filter(|pid| *pid > 0);
    (pid.filter(|_| namespace == pid_namespace()), served)
}

/// The process id namespace of this process; empty on a system without them.
fn pid_namespace() -> String {
    std::fs::read_link("/proc/self/ns/pid")
        .map(|link| link.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Take the access of the group and of others away from the state directory
/// `dir`, which holds the private key and the trust files: whoever can write to
/// the directory can replace a file in it whatever the mode of the file is.
///
/// Returns what the operator should know: that the mode was changed, or why
/// others still have access. A directory of another user cannot be changed, and
/// is no reason to stop: a volume can belong to root and give the daemon access
/// through its group.
pub fn restrict_state_dir(dir: &Path) -> io::Result<Option<String>> {
    let meta = std::fs::metadata(dir)?;
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 == 0 {
        return Ok(None);
    }
    let private = std::fs::Permissions::from_mode(mode & !0o077);
    Ok(Some(match std::fs::set_permissions(dir, private) {
        Ok(()) => format!(
            "{} had mode {mode:04o}; the access of the group and of others was removed",
            dir.display()
        ),
        Err(e) => format!(
            "{} has mode {mode:04o} and belongs to the user {}: others can read or replace \
             the keys, the configuration and the trust files in it, and this cannot be \
             corrected here ({e})",
            dir.display(),
            meta.uid()
        ),
    }))
}

/// Who listens on a socket path.
enum Listener {
    /// Nobody: nothing or no socket is there, or the socket refuses
    /// connections.
    None,
    /// A process accepts connections; its id, if the system tells it.
    Live(Option<i32>),
}

async fn probe(socket: &Path) -> io::Result<Listener> {
    match std::fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => {}
        Ok(_) => return Ok(Listener::None),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Listener::None),
        Err(e) => return Err(e),
    }
    match tokio::time::timeout(PROBE_TIMEOUT, UnixStream::connect(socket)).await {
        Ok(Ok(stream)) => Ok(Listener::Live(
            // 0 stands for a process in another container.
            stream
                .peer_cred()
                .ok()
                .and_then(|cred| cred.pid())
                .filter(|pid| *pid > 0),
        )),
        // The listen queue is full (Linux reports it at once): a live socket.
        Ok(Err(e)) if e.kind() == ErrorKind::WouldBlock => Ok(Listener::Live(None)),
        Err(_elapsed) => Ok(Listener::Live(None)),
        Ok(Err(e)) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
            Ok(Listener::None)
        }
        Ok(Err(e)) => Err(e),
    }
}

fn create_private_parent(socket: &Path) -> io::Result<()> {
    match socket.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            entangle_fsutil::create_private_dir(parent)
        }
        _ => Ok(()),
    }
}

/// Whether two socket paths name the same directory entry. Taking the lock of
/// one path twice would fail, also within one process. The parent directory of
/// `served` exists, because its lock is held.
fn same_path(a: &Path, served: &Path) -> bool {
    let resolve = |p: &Path| {
        let parent = p.parent().filter(|d| !d.as_os_str().is_empty());
        let dir = std::fs::canonicalize(parent.unwrap_or(Path::new("."))).ok()?;
        Some(dir.join(p.file_name()?))
    };
    a == served || resolve(a).is_some_and(|a| Some(a) == resolve(served))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sock");
        (dir, socket)
    }

    #[tokio::test]
    async fn a_held_lock_refuses_a_second_owner_until_it_is_dropped() {
        let (_dir, socket) = tmp();
        let first = DaemonLock::for_socket(&socket).await.unwrap();
        let err = DaemonLock::for_socket(&socket).await.unwrap_err();
        assert!(matches!(err, OwnershipError::InUse { pid: None, .. }));
        let text = err.to_string();
        assert!(text.contains("ENTANGLE-E0868"), "{text}");
        assert!(text.contains(&socket.display().to_string()), "{text}");
        drop(first);
        DaemonLock::for_socket(&socket).await.unwrap();
    }

    /// Without a listener the lock file is the only way to learn who holds
    /// the lock.
    #[tokio::test]
    async fn a_held_lock_names_the_daemon_that_announced_itself() {
        let (dir, socket) = tmp();
        let first = DaemonLock::for_socket(&socket).await.unwrap();
        let me = std::process::id();
        let elsewhere = dir.path().join("other/sock");
        for (served, names_it) in [(&socket, false), (&elsewhere, true)] {
            first.announce(served).unwrap();
            let err = DaemonLock::for_socket(&socket).await.unwrap_err();
            let text = err.to_string();
            assert!(
                text.contains(&format!("process {me}")) && text.contains(&format!("kill {me}")),
                "{text}"
            );
            let named = text.contains(&elsewhere.display().to_string());
            assert_eq!(named, names_it, "{text}");
        }

        // The number of a process in another container is not one to kill.
        let note = format!("{me}\npid:[1]\n{}", elsewhere.display());
        first.lock.write_note(note.as_bytes()).unwrap();
        let text = DaemonLock::for_socket(&socket)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !text.contains("kill") && text.contains("other/sock"),
            "{text}"
        );

        // The next holder is not taken for the one before it.
        drop(first);
        let _command = DaemonLock::for_socket(&socket).await.unwrap();
        let err = DaemonLock::for_socket(&socket).await.unwrap_err();
        assert!(
            matches!(
                err,
                OwnershipError::InUse {
                    pid: None,
                    served: None,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn the_state_directory_loses_the_access_of_others() {
        let mode = |dir: &Path| std::fs::metadata(dir).unwrap().permissions().mode() & 0o7777;
        let dir = tempfile::tempdir().unwrap();
        for (before, after) in [(0o775, 0o700), (0o2750, 0o2700), (0o700, 0o700)] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(before)).unwrap();
            let changed = restrict_state_dir(dir.path()).unwrap();
            assert_eq!(changed.is_some(), before != after, "{changed:?}");
            assert_eq!(mode(dir.path()), after);
        }
    }

    /// A daemon of an earlier version listens without holding the lock.
    #[tokio::test]
    async fn a_listening_socket_without_a_lock_is_in_use_and_stays() {
        let (_dir, socket) = tmp();
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let err = DaemonLock::for_socket(&socket).await.unwrap_err();
        let me = i32::try_from(std::process::id()).unwrap();
        assert!(
            matches!(err, OwnershipError::InUse { pid: Some(pid), .. } if pid == me),
            "{err}"
        );
        assert!(err.to_string().contains(&format!("process {me}")), "{err}");
        std::os::unix::net::UnixStream::connect(&socket).expect("the socket was removed");
    }

    /// A socket whose listen queue is full belongs to a busy daemon, not to a
    /// dead one.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_socket_with_a_full_queue_is_in_use() {
        let (_dir, socket) = tmp();
        let builder = tokio::net::UnixSocket::new_stream().unwrap();
        builder.bind(&socket).unwrap();
        let _listener = builder.listen(0).unwrap();
        let mut waiting = Vec::new();
        while let Ok(stream) = UnixStream::connect(&socket).await {
            waiting.push(stream);
        }
        let err = DaemonLock::for_socket(&socket).await.unwrap_err();
        assert!(matches!(err, OwnershipError::InUse { .. }), "{err}");
        assert!(socket.exists());
    }

    #[tokio::test]
    async fn a_dead_socket_is_removed_and_anything_else_is_refused() {
        let (_dir, socket) = tmp();
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        assert!(socket.exists());
        drop(DaemonLock::for_socket(&socket).await.unwrap());
        assert!(!socket.exists());

        std::fs::write(&socket, "not a socket").unwrap();
        let err = DaemonLock::for_socket(&socket).await.unwrap_err();
        assert!(matches!(err, OwnershipError::NotASocket { .. }), "{err}");
        assert_eq!(std::fs::read(&socket).unwrap(), b"not a socket");
    }

    #[tokio::test]
    async fn the_home_lock_is_separate_unless_it_is_the_same_socket() {
        let (dir, socket) = tmp();
        let home = dir.path().join("home/sock");
        let served = DaemonLock::for_socket(&socket).await.unwrap();
        let first = DaemonLock::for_home(&home, &served).await.unwrap();
        assert!(first.is_some());
        let err = DaemonLock::for_home(&home, &served).await.unwrap_err();
        assert!(matches!(err, OwnershipError::InUse { .. }), "{err}");

        // Other spellings of the served path do not lock it a second time.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        for same in [socket.clone(), link.join("sock")] {
            let lock = DaemonLock::for_home(&same, &served).await.unwrap();
            assert!(lock.is_none(), "{}", same.display());
        }
    }
}
