//! `entangled status`: ask the daemon on a socket for its version, within a
//! fixed time. The systemd and Docker set-ups use it as a health check, so a
//! daemon that no longer answers must end in an error and not in a wait.

use anyhow::Context as _;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

/// How long `entangled status` waits in total. Less than the 10 s after which
/// the Docker health check stops the command.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest answer that is read.
const MAX_ANSWER_BYTES: u64 = 64 * 1024;

/// Send a `version` request to the daemon at `socket` and return its answer,
/// one line of JSON-RPC. Fails if there is no complete answer after `timeout`.
pub async fn version_line(socket: &Path, timeout: Duration) -> anyhow::Result<String> {
    tokio::time::timeout(timeout, request(socket))
        .await
        .unwrap_or_else(|_elapsed| {
            anyhow::bail!(
                "ENTANGLE-E0873: the daemon at {} runs but did not answer \
                 within {timeout:?}; restart it if this does not pass",
                socket.display()
            )
        })
}

async fn request(socket: &Path) -> anyhow::Result<String> {
    let mut stream = entangle_rpc::client::connect_when_free(socket)
        .await
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let mut request = String::new();
    if let Some(token) = entangle_rpc::auth::read_token(socket) {
        request = entangle_rpc::auth::auth_line(&token) + "\n";
    }
    request.push_str("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"version\",\"params\":{}}\n");
    stream.write_all(request.as_bytes()).await?;

    let mut answer = String::new();
    BufReader::new(stream.take(MAX_ANSWER_BYTES))
        .read_line(&mut answer)
        .await?;
    anyhow::ensure!(
        answer.ends_with('\n'),
        "the daemon at {} closed the connection without an answer",
        socket.display()
    );
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listener that takes the request and then does what `answer` says.
    fn fake_daemon(answer: Option<&'static str>) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            match answer {
                Some(text) => stream.write_all(text.as_bytes()).await.unwrap(),
                None => std::future::pending().await,
            }
        });
        (dir, socket)
    }

    #[tokio::test]
    async fn a_daemon_that_does_not_answer_is_an_error_after_the_timeout() {
        let (_dir, socket) = fake_daemon(None);
        let ask = version_line(&socket, Duration::from_millis(100));
        let err = tokio::time::timeout(Duration::from_secs(30), ask)
            .await
            .expect("version_line has no timeout")
            .unwrap_err()
            .to_string();
        assert!(err.contains("ENTANGLE-E0873"), "{err}");
        assert!(err.contains(&socket.display().to_string()), "{err}");
    }

    #[tokio::test]
    async fn only_a_complete_line_is_an_answer() {
        let (_dir, socket) = fake_daemon(Some("{\"id\":1}\n"));
        let line = version_line(&socket, STATUS_TIMEOUT).await.unwrap();
        assert_eq!(line, "{\"id\":1}\n");
        for partial in ["", "{\"id\":"] {
            let (_dir, socket) = fake_daemon(Some(partial));
            let err = version_line(&socket, STATUS_TIMEOUT).await.unwrap_err();
            assert!(err.to_string().contains("without an answer"), "{err}");
        }
    }

    /// Connections that the daemon has not accepted yet fill its queue: the
    /// request waits for a place.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_full_queue_of_connections_is_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sock");
        let listener = tokio::net::UnixSocket::new_stream().unwrap();
        listener.bind(&socket).unwrap();
        let listener = listener.listen(1).unwrap();
        let mut waiting = Vec::new();
        while let Ok(stream) = tokio::net::UnixStream::connect(&socket).await {
            waiting.push(stream);
        }
        // The first poll of the request finds the queue full; only then are
        // the connections accepted.
        let serve = async {
            for _ in 0..waiting.len() {
                drop(listener.accept().await.unwrap());
            }
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"{}\n").await.unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            biased;
            line = version_line(&socket, Duration::from_secs(60)) => {
                assert_eq!(line.unwrap(), "{}\n");
            }
            () = serve => {}
        }
    }
}
