use entangle_rpc::{Client, RpcError};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

/// Spin up a fake UDS server that accepts one connection, reads one line,
/// and replies with `reply_json`, then shuts down.
async fn fake_server(sock_path: PathBuf, reply_json: &'static str) {
    let listener = UnixListener::bind(&sock_path).expect("bind");
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (rd, mut wr) = stream.into_split();
        let mut lines = BufReader::new(rd).lines();
        // consume the request line
        let _ = lines.next_line().await;
        wr.write_all(reply_json.as_bytes()).await.expect("write");
        wr.write_all(b"\n").await.expect("write newline");
        wr.flush().await.expect("flush");
    });
}

#[tokio::test]
async fn test_version_happy_path() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("test.sock");

    fake_server(
        sock.clone(),
        r#"{"jsonrpc":"2.0","id":1,"result":{"entangled":"0.1.0","runtime":"wasmtime-36","types":"0.1.0"}}"#,
    )
    .await;

    // give the listener a moment to be ready
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let client = Client::new(&sock);
    let v = client.version().await.expect("version call");
    assert_eq!(v.entangled, "0.1.0");
    assert_eq!(v.runtime, "wasmtime-36");
    assert_eq!(v.types, "0.1.0");
}

#[tokio::test]
async fn test_plugins_load_returns_plugin_id() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("test.sock");

    fake_server(
        sock.clone(),
        r#"{"jsonrpc":"2.0","id":1,"result":{"plugin_id":"my-plugin-abc123"}}"#,
    )
    .await;

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let client = Client::new(&sock);
    let res = client
        .plugins_load("/opt/plugins/my-plugin")
        .await
        .expect("plugins_load");
    assert_eq!(res.plugin_id, "my-plugin-abc123");
}

#[tokio::test]
async fn test_rpc_error_method_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("test.sock");

    fake_server(
        sock.clone(),
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#,
    )
    .await;

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let client = Client::new(&sock);
    let err = client.version().await.expect_err("should be rpc error");

    match err {
        RpcError::Rpc { code, message, .. } => {
            assert_eq!(code, -32601);
            assert_eq!(message, "method not found");
        }
        other => panic!("expected RpcError::Rpc, got {other:?}"),
    }
}

#[tokio::test]
async fn test_daemon_not_running() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("nonexistent.sock");
    // socket file is never created — simulates daemon not running

    let client = Client::new(&sock);
    let err = client.version().await.expect_err("should be not running");

    assert!(
        matches!(err, RpcError::DaemonNotRunning(_)),
        "expected DaemonNotRunning, got {err:?}"
    );
}

#[tokio::test]
async fn test_malformed_response() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("test.sock");

    // Server sends garbage instead of valid JSON-RPC
    fake_server(sock.clone(), "this is not json at all!!!").await;

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let client = Client::new(&sock);
    let err = client.version().await.expect_err("should be malformed");

    assert!(
        matches!(err, RpcError::Json(_)),
        "expected RpcError::Json for garbage, got {err:?}"
    );
}

#[tokio::test]
async fn test_malformed_missing_result_field() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("test.sock");

    // Valid JSON but neither `result` nor `error` field
    fake_server(sock.clone(), r#"{"jsonrpc":"2.0","id":1}"#).await;

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let client = Client::new(&sock);
    let err = client.version().await.expect_err("should be malformed");

    assert!(
        matches!(err, RpcError::Malformed(_)),
        "expected RpcError::Malformed, got {err:?}"
    );
}

/// A capped client refuses a response line over the cap instead of
/// buffering it, and accepts one at the cap.
#[tokio::test]
async fn max_response_bytes_refuses_an_oversized_reply() {
    const REPLY: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"output":[1,2,3,4,5,6,7,8]}}"#;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("big.sock");
    fake_server(sock.clone(), REPLY).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let client = Client::new(&sock).with_max_response_bytes(REPLY.len() - 1);
    let err = client.plugins_invoke("p", vec![], 1000).await.unwrap_err();
    assert!(
        matches!(&err, RpcError::Malformed(m) if m.contains("larger than")),
        "{err}"
    );

    let sock = dir.path().join("fits.sock");
    fake_server(sock.clone(), REPLY).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let client = Client::new(&sock).with_max_response_bytes(REPLY.len());
    let out = client.plugins_invoke("p", vec![], 1000).await.unwrap();
    assert_eq!(out.output, vec![1, 2, 3, 4, 5, 6, 7, 8]);
}

/// A server that closes before it has read a request to its end: its answer is
/// reported if there is one, and otherwise that the connection broke.
#[tokio::test]
async fn the_answer_to_a_request_that_was_cut_off_is_reported() {
    const REFUSAL: &[u8] =
        b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,\"message\":\"unauthorized\"}}\n";
    for answer in [REFUSAL, b""] {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("cut.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(answer).await.unwrap();
        });
        // More than the buffers of a socket hold.
        let input = vec![7; 4_000_000];
        let err = Client::new(&sock)
            .plugins_invoke("p", input, 1000)
            .await
            .unwrap_err();
        if answer.is_empty() {
            assert!(matches!(&err, RpcError::Io(_)), "{err}");
        } else {
            assert!(matches!(&err, RpcError::Rpc { code: -32001, .. }), "{err}");
        }
    }
}

/// A request over the daemon's limit for its method is not sent.
#[tokio::test]
async fn an_oversized_request_is_refused_before_it_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("limit.sock");
    // Nothing accepts on this socket: the call must fail without it.
    let _listener = UnixListener::bind(&sock).unwrap();
    let client = Client::new(&sock);

    let long = "x".repeat(entangle_rpc::limits::MAX_CONTROL_REQUEST_BYTES);
    let err = client.plugins_unload(&long).await.unwrap_err();
    assert!(
        matches!(&err, RpcError::RequestTooLarge { method, .. } if method == "plugins/unload"),
        "{err}"
    );
    assert!(err.to_string().starts_with("ENTANGLE-E0604: "), "{err}");
}

/// A daemon that is behind with accepting connections: a call waits for a
/// place in the queue, and only for the connect timeout.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_full_queue_of_connections_is_waited_for() {
    use std::io::ErrorKind;
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("busy.sock");
    let listener = tokio::net::UnixSocket::new_stream().unwrap();
    listener.bind(&sock).unwrap();
    let listener = listener.listen(1).unwrap();
    let mut waiting = Vec::new();
    loop {
        match tokio::net::UnixStream::connect(&sock).await {
            Ok(stream) => waiting.push(stream),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => panic!("{e}"),
        }
    }

    let hasty = Client::new(&sock).with_connect_timeout(Duration::from_millis(50));
    let err = hasty.version().await.unwrap_err();
    assert!(matches!(err, RpcError::ConnectTimeout { .. }), "{err}");

    // The first poll of the call finds the queue full; only then are the
    // connections accepted.
    let client = Client::new(&sock).with_connect_timeout(Duration::from_secs(60));
    let serve = async {
        for _ in 0..waiting.len() {
            drop(listener.accept().await.unwrap());
        }
        let (mut stream, _) = listener.accept().await.unwrap();
        let answer = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"plugins\":[]}}\n";
        stream.write_all(answer).await.unwrap();
        std::future::pending::<()>().await;
    };
    tokio::select! {
        biased;
        answer = client.plugins_list() => {
            answer.unwrap();
        }
        () = serve => {}
    }
}
