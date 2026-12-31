//! Whether a daemon uses the state directory.
//!
//! A daemon that is starting, or that serves another `--socket`, has no socket
//! at the default path, but it has read `config.toml` and works with the state
//! files. A command that changes files because no daemon runs must therefore
//! ask the daemon's lock ([`DaemonLock`]) and not only the socket.

use std::future::Future;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Context as _, Result};
use entangle_bin::ownership::{DaemonLock, OwnershipError};
use entangle_fsutil::lock_path;
use entangle_rpc::{Client as RpcClient, RpcError};

use crate::config;

/// How long to wait for a daemon that holds the lock of the state directory but
/// has no socket yet, or for another command that holds it for a moment.
const START_WAIT: Duration = Duration::from_secs(5);

pub(crate) enum Daemon<T> {
    /// It answered.
    Running(T),
    /// None uses the state directory, and none can start while the lock is
    /// held.
    Stopped(DaemonLock),
}

/// Whether somebody listens on the socket, by the error of a request to it.
/// `None`: that is not known.
pub(crate) fn listens(error: &RpcError) -> Option<bool> {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
    match error {
        RpcError::DaemonNotRunning(_) => Some(false),
        // Only somebody who accepted the connection can end it. Any other I/O
        // error can come before the kernel looks for a listener: no
        // permission, or a path that cannot be looked up.
        RpcError::Io(e) => matches!(e.kind(), BrokenPipe | ConnectionReset).then_some(true),
        // An answer, or a full queue of connections, needs a listener.
        _ => Some(true),
    }
}

/// Why [`find_daemon_of`] has neither an answer nor the proof that no daemon
/// runs.
pub(crate) enum Unreached {
    /// Something listens, and the request failed.
    Asked(RpcError),
    /// The lock of the default socket could not be had.
    Locked(OwnershipError),
}

/// The answer of the running daemon to `ask`, or the proof that none runs.
/// Fails if a daemon runs that cannot be asked.
pub(crate) async fn find_daemon<T, F>(ask: impl Fn() -> F) -> Result<Daemon<T>>
where
    F: Future<Output = Result<T, RpcError>>,
{
    let socket = RpcClient::default_socket();
    let unreached = match find_daemon_of(&socket, START_WAIT, ask).await {
        Ok(daemon) => return Ok(daemon),
        Err(unreached) => unreached,
    };
    match unreached {
        Unreached::Asked(e) => Err(e).context("asking the daemon (nothing was changed)"),
        Unreached::Locked(e) => match e.holder() {
            Some(holder) => bail!(
                "ENTANGLE-E0879: {} is used by {holder}, but there is no daemon to talk to at \
                 {}. Nothing was changed. If the daemon is starting, run this again when it is \
                 ready. If it was started with another --socket, stop it, run this again and \
                 start it.",
                config::entangle_dir().display(),
                socket.display()
            ),
            None => Err(e).context("finding out whether a daemon is running (nothing was changed)"),
        },
    }
}

/// The wait of [`find_daemon`], for a caller with its own messages: `home` is
/// the default socket, whose lock says whether a daemon runs, and `wait` is
/// how long that lock may be held while nobody answers `ask`.
pub(crate) async fn find_daemon_of<T, F>(
    home: &Path,
    wait: Duration,
    ask: impl Fn() -> F,
) -> Result<Daemon<T>, Unreached>
where
    F: Future<Output = Result<T, RpcError>>,
{
    let deadline = Instant::now() + wait;
    loop {
        match ask().await {
            Ok(answer) => return Ok(Daemon::Running(answer)),
            Err(RpcError::DaemonNotRunning(_)) => {}
            Err(e) => return Err(Unreached::Asked(e)),
        }
        match DaemonLock::for_socket(home).await {
            Ok(lock) => return Ok(Daemon::Stopped(lock)),
            Err(OwnershipError::InUse { .. }) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(Unreached::Locked(e)),
        }
    }
}

/// Whether a daemon uses the state directory now. If that cannot be found out,
/// it says why on stderr and the answer is yes. Creates nothing: where no
/// daemon has ever run there is neither a lock file nor a socket.
pub(crate) async fn is_in_use() -> bool {
    let socket = RpcClient::default_socket();
    let is_missing = |path: &Path| matches!(path.try_exists(), Ok(false));
    if is_missing(&lock_path(&socket)) && is_missing(&socket) {
        return false;
    }
    match DaemonLock::for_socket(&socket).await {
        // The daemon refuses to start with something else in place of its socket.
        Ok(_) | Err(OwnershipError::NotASocket { .. }) => false,
        Err(OwnershipError::InUse { .. }) => true,
        Err(e @ (OwnershipError::Lock { .. } | OwnershipError::Probe { .. })) => {
            eprintln!("warning: it is not known whether a daemon runs, so one is assumed: {e}");
            true
        }
    }
}
