//! Telling a running daemon that the set of revoked keys has changed.
//!
//! The set is on disk when this starts, so the question here is only whether a
//! daemon goes on without it. "No daemon" is therefore not concluded from a
//! missing socket: a daemon that is starting, or that serves another
//! `--socket`, holds the lock of the default socket.

use super::{Fingerprint, TrustError};
use entangle_bin::ownership::{DaemonLock, OwnershipError};
use entangle_rpc::{Client, RpcError};
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant};

/// What came of telling the daemon.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// The daemon enforces the set.
    Applied {
        /// The plugins it unloaded for it.
        unloaded: Vec<String>,
        /// The plugins that were unloaded or replaced before and still have
        /// running calls.
        draining: Vec<String>,
        /// How long calls that still run on all of these may go on, at most.
        grace: Duration,
    },
    /// No daemon uses this home.
    NoDaemon,
}

/// How long to wait.
struct Patience {
    /// For the answer of a daemon that listens.
    answer: Duration,
    /// For a lock that is held while nobody listens: the daemon is starting,
    /// or another command holds it for a moment.
    lock: Duration,
}

const PATIENCE: Patience = Patience {
    answer: Duration::from_secs(30),
    lock: Duration::from_secs(5),
};

/// Have the daemon of this home read the set in `path` again, and check that
/// each key of `expected` is revoked there, or not, as it says.
///
/// `socket` is the `--socket` of that daemon, if the operator named one. Call
/// this directly after the change is saved, before anything is printed: a
/// write to a closed pipe ends the process.
pub(super) async fn tell_daemon(
    path: &Path,
    socket: Option<&Path>,
    expected: &[(Fingerprint, bool)],
) -> Result<Answer, TrustError> {
    let home = Client::default_socket();
    tell(socket.unwrap_or(&home), &home, expected, &PATIENCE)
        .await
        .map_err(|reason| TrustError::Daemon {
            path: path.to_path_buf(),
            reason,
        })
}

/// The plugins loaded in the daemon, none if no daemon uses this home.
pub(super) async fn loaded_plugins(socket: Option<&Path>) -> Result<Vec<String>, String> {
    let home = Client::default_socket();
    let socket = socket.unwrap_or(&home);
    let client = Client::new(socket);
    match tokio::time::timeout(PATIENCE.answer, client.plugins_list()).await {
        Ok(Ok(list)) => Ok(list.plugins),
        Ok(Err(e)) if nobody_listens(&e) => match DaemonLock::for_socket(&home).await {
            Ok(_lock) => Ok(Vec::new()),
            Err(_) => Err(format!(
                "a process uses this home and does not listen on {}",
                socket.display()
            )),
        },
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("it does not answer".into()),
    }
}

/// Whether the socket is missing, or was left by a daemon that is gone.
fn nobody_listens(error: &RpcError) -> bool {
    match error {
        RpcError::DaemonNotRunning(_) => true,
        RpcError::Io(e) => matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound),
        _ => false,
    }
}

/// Tell the daemon on `socket`. The lock of `home`, the default socket, says
/// whether a daemon uses this home at all, whatever it listens on.
///
/// The error text says what the daemon does now and what helps.
async fn tell(
    socket: &Path,
    home: &Path,
    expected: &[(Fingerprint, bool)],
    patience: &Patience,
) -> Result<Answer, String> {
    const REPEAT: &str = "Repeat the command, or restart the daemon";
    let client = Client::new(socket);
    let started = Instant::now();
    loop {
        let answer = tokio::time::timeout(patience.answer, client.trust_apply_revocations()).await;
        let error = match answer {
            Err(_) => {
                return Err(format!(
                    "the daemon did not answer within {} seconds. {REPEAT}",
                    patience.answer.as_secs_f64()
                ))
            }
            Ok(Ok(applied)) => {
                for (key, revoked) in expected {
                    let key = hex::encode(key);
                    if applied.revoked.contains(&key) != *revoked {
                        return Err(format!(
                            "the running daemon has another state for the key {key}: it uses \
                             another home directory, or the file was changed again meanwhile. \
                             {REPEAT}"
                        ));
                    }
                }
                return Ok(Answer::Applied {
                    unloaded: applied.unloaded,
                    draining: applied.draining,
                    grace: Duration::from_millis(applied.grace_ms),
                });
            }
            Ok(Err(error)) => error,
        };
        match error {
            error if nobody_listens(&error) => {}
            RpcError::Rpc { code: -32601, .. } => {
                return Err(
                    "the running daemon is an older version that does not know revocations and \
                     ignores them. Restart it with this version. Until then `entangle keyring \
                     remove` stops new loads of a key and `entangle plugins unload` stops its \
                     plugins"
                        .into(),
                )
            }
            other => return Err(format!("the daemon did not apply it: {other}. {REPEAT}")),
        }
        // Nobody listens. Whoever gets the lock of the default socket knows
        // that no daemon uses this home; it is released at once.
        match DaemonLock::for_socket(home).await {
            Ok(_lock) => return Ok(Answer::NoDaemon),
            Err(OwnershipError::InUse { .. }) if started.elapsed() < patience.lock => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(OwnershipError::InUse { pid: Some(_), .. }) => {
                return Err(format!(
                    "the daemon of this home listens on {}, not on {}. Repeat the command \
                     without --socket",
                    home.display(),
                    socket.display()
                ))
            }
            Err(OwnershipError::InUse { .. }) => {
                return Err(format!(
                    "a process uses this home and does not listen on {}. If it is a daemon that \
                     serves another --socket, name it here too: `--socket <PATH>`. Restarting \
                     that daemon with this version also puts the change in force, but this \
                     command cannot confirm it without the right --socket. If it is a daemon \
                     that is still starting, or another entangle command, repeat this command",
                    socket.display()
                ))
            }
            Err(e) => {
                return Err(format!(
                    "it is not known whether a daemon is running: {e}. {REPEAT}"
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_fsutil::FileLock;
    use std::path::PathBuf;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixListener;

    const KEY: Fingerprint = [0xab; 16];

    /// Waits long for what must come, and shortly for what must not.
    const IMPATIENT: Patience = Patience {
        answer: Duration::from_millis(300),
        lock: Duration::from_millis(300),
    };
    const PATIENT: Patience = Patience {
        answer: Duration::from_secs(60),
        lock: Duration::from_secs(60),
    };

    fn socket() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sock");
        (dir, socket)
    }

    /// Answer every request with `body` (`"result":…` or `"error":…`).
    fn serve(socket: &Path, body: Option<&'static str>) {
        let listener = UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut line = String::new();
                let mut reader = BufReader::new(&mut stream);
                while !line.contains("\"method\"") {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap() == 0 {
                        break;
                    }
                }
                let id = serde_json::from_str::<serde_json::Value>(&line)
                    .map(|request| request["id"].clone())
                    .unwrap_or_default();
                if let Some(body) = body {
                    let reply = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},{body}}}\n");
                    let _ = stream.write_all(reply.as_bytes()).await;
                }
                open.push(stream);
            }
        });
    }

    #[tokio::test]
    async fn an_answer_counts_only_if_it_has_the_expected_keys() {
        let (_dir, socket) = socket();
        serve(
            &socket,
            Some(
                r#""result":{"revoked":["abababababababababababababababab"],"unloaded":["p"],"grace_ms":1500}"#,
            ),
        );
        let applied = tell(&socket, &socket, &[(KEY, true)], &PATIENT)
            .await
            .unwrap();
        let expected = Answer::Applied {
            unloaded: vec!["p".into()],
            draining: vec![],
            grace: Duration::from_millis(1500),
        };
        assert_eq!(applied, expected);
        for wrong in [(KEY, false), ([1; 16], true)] {
            let err = tell(&socket, &socket, &[(KEY, true), wrong], &PATIENT).await;
            assert!(err.unwrap_err().contains("another home directory"));
        }
    }

    #[tokio::test]
    async fn a_daemon_that_does_not_apply_the_set_is_an_error() {
        for (body, text) in [
            (
                Some(r#""error":{"code":-32601,"message":"method not found"}"#),
                "older version",
            ),
            (
                Some(r#""error":{"code":-32000,"message":"ENTANGLE-E0950: damaged"}"#),
                "ENTANGLE-E0950: damaged",
            ),
            (None, "did not answer within 0.3 seconds"),
        ] {
            let (_dir, socket) = socket();
            serve(&socket, body);
            let patience = if body.is_some() { &PATIENT } else { &IMPATIENT };
            let err = tell(&socket, &socket, &[(KEY, true)], patience)
                .await
                .unwrap_err();
            assert!(err.contains(text), "{err}");
        }
    }

    /// Nobody listens on the named socket, but the daemon of the home does on
    /// the default one.
    #[tokio::test]
    async fn a_wrong_socket_does_not_hide_the_daemon() {
        let (_dir, home) = socket();
        serve(&home, None);
        let wrong = home.with_file_name("typo");
        let err = tell(&wrong, &home, &[], &IMPATIENT).await.unwrap_err();
        assert!(err.contains("without --socket"), "{err}");
    }

    #[tokio::test]
    async fn no_daemon_is_not_concluded_while_the_lock_is_held() {
        let (_dir, socket) = socket();
        // Nothing there, and a socket that a dead daemon left.
        assert_eq!(
            tell(&socket, &socket, &[], &PATIENT).await,
            Ok(Answer::NoDaemon)
        );
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        assert_eq!(
            tell(&socket, &socket, &[], &PATIENT).await,
            Ok(Answer::NoDaemon)
        );

        // A daemon with another --socket.
        let lock = FileLock::try_acquire(&socket).unwrap().unwrap();
        let err = tell(&socket, &socket, &[], &IMPATIENT).await.unwrap_err();
        assert!(err.contains("another --socket"), "{err}");

        // The operator named a socket where nobody listens.
        let err = tell(&socket.with_file_name("typo"), &socket, &[], &IMPATIENT).await;
        assert!(err.unwrap_err().contains("another --socket"));

        // Another command that held it for a moment: no error, no repeat.
        let waiting = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(lock);
        };
        let (answer, ()) = tokio::join!(tell(&socket, &socket, &[], &PATIENT), waiting);
        assert_eq!(answer, Ok(Answer::NoDaemon));
    }
}
