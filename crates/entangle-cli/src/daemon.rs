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

/// The answer of the running daemon to `ask`, or the proof that none runs.
/// Fails if a daemon runs that cannot be asked.
pub(crate) async fn find_daemon<T, F>(ask: impl Fn() -> F) -> Result<Daemon<T>>
where
    F: Future<Output = Result<T, RpcError>>,
{
    let socket = RpcClient::default_socket();
    let deadline = Instant::now() + START_WAIT;
    loop {
        match ask().await {
            Ok(answer) => return Ok(Daemon::Running(answer)),
            Err(RpcError::DaemonNotRunning(_)) => {}
            Err(e) => return Err(e).context("asking the daemon (nothing was changed)"),
        }
        match DaemonLock::for_socket(&socket).await {
            Ok(lock) => return Ok(Daemon::Stopped(lock)),
            Err(OwnershipError::InUse { .. }) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => match e.holder() {
                Some(holder) => bail!(
                    "ENTANGLE-E0879: {} is used by {holder}, but there is no daemon to talk to \
                     at {}. Nothing was changed. If the daemon is starting, run this again when \
                     it is ready. If it was started with another --socket, stop it, run this \
                     again and start it.",
                    config::entangle_dir().display(),
                    socket.display()
                ),
                None => {
                    return Err(e)
                        .context("finding out whether a daemon is running (nothing was changed)")
                }
            },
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
