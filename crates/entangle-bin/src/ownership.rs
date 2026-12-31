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
//! The lock is advisory, and a daemon of an earlier version does not take it.
//! Both constructors therefore also connect to the socket: a socket that
//! accepts a connection is in use.

use entangle_fsutil::{lock_path, FileLock};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _};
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
        .socket.display(), describe_holder(.socket, *.pid), remedy(.socket, *.pid)
    )]
    InUse {
        /// The socket whose lock is held or that accepts connections.
        socket: PathBuf,
        /// The process that listens on it, if one answered.
        pid: Option<i32>,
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

fn describe_holder(socket: &Path, pid: Option<i32>) -> String {
    match pid {
        Some(pid) => format!("a running daemon (process {pid})"),
        None => format!(
            "another process that holds {} (a daemon that is starting, is stopping or uses \
             another --socket, or an `entangle` command that must not run beside a daemon)",
            lock_path(socket).display()
        ),
    }
}

fn remedy(socket: &Path, pid: Option<i32>) -> String {
    match pid {
        Some(pid) => format!(
            "To replace that daemon, stop it with its service manager or with `kill {pid}`, \
             then start this one"
        ),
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
    _lock: FileLock,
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

    /// Own the state directory of `default_socket` for a command that must not
    /// run beside a daemon. What is at the socket path stays there.
    pub async fn for_command(default_socket: &Path) -> Result<Self, OwnershipError> {
        Self::take(default_socket).await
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
            return Err(OwnershipError::InUse {
                socket: socket.to_path_buf(),
                pid: match probe(socket).await {
                    Ok(Listener::Live(pid)) => pid,
                    _ => None,
                },
            });
        };
        match probe(socket).await {
            Ok(Listener::None) => Ok(Self {
                socket: socket.to_path_buf(),
                _lock: lock,
            }),
            Ok(Listener::Live(pid)) => Err(OwnershipError::InUse {
                socket: socket.to_path_buf(),
                pid,
            }),
            Err(source) => Err(OwnershipError::Probe {
                socket: socket.to_path_buf(),
                source,
            }),
        }
    }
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
        Some(parent) if !parent.as_os_str().is_empty() => std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent),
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
    async fn a_command_owns_the_state_directory_and_removes_nothing() {
        let (_dir, socket) = tmp();
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        let command = DaemonLock::for_command(&socket).await.unwrap();
        assert!(socket.exists());
        let err = DaemonLock::for_socket(&socket).await.unwrap_err();
        assert!(matches!(err, OwnershipError::InUse { .. }), "{err}");
        drop(command);
        let _daemon = DaemonLock::for_socket(&socket).await.unwrap();
        let err = DaemonLock::for_command(&socket).await.unwrap_err();
        assert!(matches!(err, OwnershipError::InUse { .. }), "{err}");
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
