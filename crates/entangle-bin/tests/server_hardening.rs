//! Integration tests for the hardened UDS server transport:
//! request-size limits, socket permissions, stale-socket handling, and
//! accept-loop permit recycling.
//!
//! Hermetic: every test binds its own socket under a fresh temp dir; no
//! running daemon is required.

use entangle_bin::{server, state::DaemonState};
use entangle_peers::PeerStore;
use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_signing::{IdentityKeyPair, Keyring};
use entangle_types::peer_id::PeerId;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

// ── helpers ───────────────────────────────────────────────────────────────────

fn make_state() -> Arc<DaemonState> {
    let kernel = Arc::new(
        Kernel::new(KernelConfig::default(), Keyring::new())
            .expect("kernel construction must not fail in tests"),
    );
    let worker_pool = WorkerPool::new();
    let identity = IdentityKeyPair::generate();
    let local_peer_id = PeerId::from_public_key_bytes(identity.public().as_bytes());
    let dispatcher = Arc::new(Dispatcher::new(
        worker_pool.clone(),
        kernel.clone(),
        local_peer_id,
    ));
    Arc::new(DaemonState::new(
        kernel,
        dispatcher,
        worker_pool,
        PeerStore::new(),
        identity,
        "test-node".to_owned(),
    ))
}

fn tmp_sock(label: &str) -> PathBuf {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(format!("{label}.sock"));
    // Leak TempDir so the directory survives for the duration of the test.
    std::mem::forget(dir);
    path
}

/// Spawn the RPC server task and connect to it, retrying until the socket
/// is bound.
async fn start_and_connect(socket_path: &PathBuf, state: Arc<DaemonState>) -> UnixStream {
    let sp = socket_path.clone();
    tokio::spawn(async move {
        let _ = server::serve(sp, state).await;
    });
    connect_with_retry(socket_path).await
}

async fn connect_with_retry(socket_path: &PathBuf) -> UnixStream {
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        if let Ok(mut s) = UnixStream::connect(socket_path).await {
            // The daemon requires the per-start token on every connection.
            let token =
                entangle_rpc::auth::read_token(socket_path).expect("token file next to socket");
            s.write_all(format!("{}\n", entangle_rpc::auth::auth_line(&token)).as_bytes())
                .await
                .unwrap();
            return s;
        }
    }
    panic!("failed to connect to test RPC server within 500 ms");
}

/// A request for `method` with `fields` in `params`, padded (via an ignored
/// string param) to exactly `total_len` bytes, excluding the trailing `\n`.
fn padded_request(id: u64, method: &str, fields: &str, total_len: usize) -> String {
    let prefix =
        format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{{fields}"pad":""#);
    let suffix = r#""}}"#;
    let pad_len = total_len
        .checked_sub(prefix.len() + suffix.len())
        .expect("total_len too small for envelope");
    let mut req = String::with_capacity(total_len);
    req.push_str(&prefix);
    req.extend(std::iter::repeat_n('x', pad_len));
    req.push_str(suffix);
    assert_eq!(req.len(), total_len);
    req
}

/// Valid `plugins/invoke` parameters naming a plugin that is not loaded.
const INVOKE_FIELDS: &str =
    r#""plugin_id":"0123456789abcdef0123456789abcdef/absent@0.1.0","input":[1],"timeout_ms":1,"#;

/// Send one line on an authenticated connection and read the reply.
async fn round_trip(stream: &mut BufReader<UnixStream>, request: &str) -> serde_json::Value {
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(b"\n").await.unwrap();
    stream.flush().await.unwrap();
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    serde_json::from_str(&line).expect("response must be valid JSON")
}

// ── request-size limits ───────────────────────────────────────────────────────

/// A request line of exactly `MAX_REQUEST_BYTES` (plus its `\n` delimiter)
/// for a method with task input is dispatched: no off-by-one at the cap.
#[tokio::test(flavor = "multi_thread")]
async fn request_at_exactly_the_cap_succeeds() {
    let sock = tmp_sock("cap_exact");
    let mut stream = BufReader::new(start_and_connect(&sock, make_state()).await);

    for method in ["plugins/invoke", "compute/dispatch"] {
        let fields = if method == "plugins/invoke" {
            INVOKE_FIELDS.to_owned()
        } else {
            format!(
                r#"{INVOKE_FIELDS}"cpu_cores":0,"memory_bytes":0,"gpu_required":false,"gpu_vram_min_bytes":0,"integrity":{{"kind":"none"}},"#
            )
        };
        let req = padded_request(42, method, &fields, server::MAX_REQUEST_BYTES);
        let v = round_trip(&mut stream, &req).await;
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 42);
        // The handler ran: it looked the plugin up.
        assert_eq!(v["error"]["code"], -32000, "{method}: {v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("not loaded"),
            "{method}: {v}"
        );
    }
}

/// Every other method, known or not, has the small limit. An over-limit
/// request is answered with `-32600` under its own id, and the connection
/// goes on.
#[tokio::test(flavor = "multi_thread")]
async fn other_methods_have_the_small_limit() {
    use entangle_rpc::limits::MAX_CONTROL_REQUEST_BYTES as SMALL;
    let sock = tmp_sock("cap_small");
    let mut stream = BufReader::new(start_and_connect(&sock, make_state()).await);

    let v = round_trip(&mut stream, &padded_request(1, "version", "", SMALL)).await;
    assert!(v["result"]["entangled"].is_string(), "{v}");
    let v = round_trip(&mut stream, &padded_request(2, "no/such", "", SMALL)).await;
    assert_eq!(v["error"]["code"], -32601, "{v}");

    for (id, method) in [(3, "version"), (4, "plugins/load"), (5, "no/such")] {
        let v = round_trip(&mut stream, &padded_request(id, method, "", SMALL + 1)).await;
        assert_eq!(v["id"], id, "{v}");
        assert_eq!(v["error"]["code"], -32600, "{method}: {v}");
        let message = v["error"]["message"].as_str().unwrap();
        assert!(message.starts_with("ENTANGLE-E0604: "), "{message}");
        assert_eq!(v["error"]["data"]["code"], "ENTANGLE-E0604", "{v}");
    }

    let v = round_trip(&mut stream, &padded_request(6, "version", "", 100)).await;
    assert_eq!(v["id"], 6, "the connection is still served: {v}");
}

/// A structured or very long id is refused; it is not stored and echoed.
#[tokio::test(flavor = "multi_thread")]
async fn an_array_or_object_id_is_an_invalid_request() {
    let sock = tmp_sock("bad_id");
    let mut stream = BufReader::new(start_and_connect(&sock, make_state()).await);
    let long = format!("\"{}\"", "i".repeat(1025));
    for id in ["[1,2,3]", r#"{"a":[1]}"#, "true", long.as_str()] {
        let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"version"}}"#);
        let v = round_trip(&mut stream, &req).await;
        assert_eq!(v["error"]["code"], -32600, "{id}: {v}");
        assert!(v["id"].is_null(), "{v}");
    }
    let v = round_trip(
        &mut stream,
        r#"{"jsonrpc":"2.0","id":"abc","method":"version"}"#,
    )
    .await;
    assert_eq!(v["id"], "abc", "{v}");
    assert!(v["result"]["entangled"].is_string(), "{v}");
}

/// Task parameters are decoded from the line itself; what does not fit them
/// is refused under the request's id.
#[tokio::test(flavor = "multi_thread")]
async fn bad_task_parameters_are_refused() {
    let sock = tmp_sock("bad_params");
    let mut stream = BufReader::new(start_and_connect(&sock, make_state()).await);
    for (params, code) in [
        ("null", -32602),
        (r#"{"plugin_id":"x","input":[256],"timeout_ms":1}"#, -32602),
        (r#"{"plugin_id":"x","input":[],"timeout_ms":1e999}"#, -32700),
    ] {
        let req =
            format!(r#"{{"jsonrpc":"2.0","id":9,"method":"plugins/invoke","params":{params}}}"#);
        let v = round_trip(&mut stream, &req).await;
        assert_eq!(
            (v["id"].as_u64(), v["error"]["code"].as_i64()),
            (Some(9), Some(code)),
            "{v}"
        );
    }
    let v = round_trip(
        &mut stream,
        r#"{"jsonrpc":"2.0","id":10,"method":"plugins/invoke"}"#,
    )
    .await;
    assert_eq!(v["error"]["code"], -32602, "{v}");
}

/// Before the token was presented the server reads no more than the small
/// limit: a stranger cannot make it buffer a task-sized line. The answer names
/// the token, because a line that long does not carry it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unauthenticated_connection_gets_the_small_limit() {
    use entangle_rpc::limits::MAX_CONTROL_REQUEST_BYTES as SMALL;
    let sock = tmp_sock("cap_unauth");
    drop(start_and_connect(&sock, make_state()).await);
    let mut stream = UnixStream::connect(&sock).await.unwrap();
    // No delimiter and the write side stays open: only the cap ends the read.
    stream.write_all(&vec![b'x'; SMALL + 1]).await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        reader.read_line(&mut line),
    )
    .await
    .expect("refused at the small cap, not after the read timeout")
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).expect("response must be valid JSON");
    assert_eq!(v["error"]["code"], -32001, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("token"),
        "{v}"
    );
}

/// The client reports the daemon's refusal of a request that it could not send
/// to the end, and not only that the connection broke.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_request_without_the_token_is_reported_as_unauthorized() {
    let sock = tmp_sock("no_token");
    drop(start_and_connect(&sock, make_state()).await);
    std::fs::remove_file(entangle_rpc::auth::token_path(&sock)).unwrap();
    let client = entangle_rpc::Client::new(&sock);
    for size in [10, 30_000, 2_000_000] {
        let err = client
            .plugins_invoke(
                "0123456789abcdef0123456789abcdef/absent@0.1.0",
                vec![7; size],
                1,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                entangle_rpc::RpcError::Rpc {
                    code: entangle_rpc::auth::UNAUTHORIZED,
                    ..
                }
            ),
            "{size}: {err}"
        );
    }
}

/// One byte over the cap gets a JSON-RPC `-32600` error and the connection
/// is closed — the server never buffers past the cap.
#[tokio::test(flavor = "multi_thread")]
async fn over_cap_request_returns_minus_32600_and_closes() {
    let sock = tmp_sock("cap_over");
    let mut stream = start_and_connect(&sock, make_state()).await;

    // No delimiter needed: the server detects the overrun as soon as the
    // cap is exhausted without a `\n` having arrived.
    let payload = vec![b'x'; server::MAX_REQUEST_BYTES + 1];
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();

    let v: serde_json::Value = serde_json::from_str(&line).expect("response must be valid JSON");
    assert_eq!(v["jsonrpc"], "2.0");
    assert_eq!(v["id"], serde_json::Value::Null);
    assert_eq!(
        v["error"]["code"], -32600,
        "expected -32600 invalid request"
    );

    // The server must close the connection after rejecting.
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "connection must be closed after -32600");
}

// ── socket permissions and stale-socket handling ──────────────────────────────

/// The bound socket must be mode 0600 and a freshly created parent
/// directory must be mode 0700.
#[tokio::test(flavor = "multi_thread")]
async fn socket_is_0600_and_created_parent_dir_is_0700() {
    let dir = tempfile::tempdir().expect("tempdir");
    let parent = dir.path().join("sub");
    let sock = parent.join("perm.sock");
    std::mem::forget(dir);

    // Connecting proves the server is up; only then inspect modes.
    let _stream = start_and_connect(&sock, make_state()).await;

    let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode();
    assert_eq!(sock_mode & 0o7777, 0o600, "socket must be owner-only");

    let dir_mode = std::fs::metadata(&parent).unwrap().permissions().mode();
    assert_eq!(dir_mode & 0o7777, 0o700, "socket dir must be owner-only");
}

/// A non-socket file squatting on the socket path must not be unlinked;
/// the server refuses to start instead.
#[tokio::test(flavor = "multi_thread")]
async fn refuses_to_replace_non_socket_file() {
    let sock = tmp_sock("squatter");
    std::fs::write(&sock, b"not a socket").unwrap();

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        server::serve(sock.clone(), make_state()),
    )
    .await
    .expect("serve must return promptly when the path is not a socket");

    assert!(result.is_err(), "must refuse to replace a non-socket file");
    assert_eq!(
        std::fs::read(&sock).unwrap(),
        b"not a socket",
        "squatting file must be left untouched"
    );
}

/// A genuinely stale socket (left behind by a crashed daemon) is unlinked
/// and rebound.
#[tokio::test(flavor = "multi_thread")]
async fn stale_socket_is_replaced_and_served() {
    let sock = tmp_sock("stale");
    // Simulate a crash: bind, then drop the listener without unlinking.
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    assert!(sock.exists(), "stale socket file must remain for the test");

    let mut stream = start_and_connect(&sock, make_state()).await;
    stream
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"version\",\"params\":{}}\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();

    let v: serde_json::Value = serde_json::from_str(&line).expect("response must be valid JSON");
    assert_eq!(v["id"], 5);
    assert!(v["result"]["entangled"].is_string(), "bad response: {v}");
}

/// The confirmed plugins of a ceiling change are listed in the request; many
/// of them fit.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_list_of_confirmed_plugins_is_accepted() {
    let sock = tmp_sock("many_ids");
    drop(start_and_connect(&sock, make_state()).await);
    let ids = (0..5000)
        .map(|i| format!("0123456789abcdef0123456789abcdef/a-plugin-with-a-name-{i}@0.1.0"))
        .collect();
    let applied = entangle_rpc::Client::new(&sock)
        .security_apply_max_tier(1, true, Some(ids), None)
        .await
        .unwrap();
    assert_eq!(applied.new, 1);
}

// ── accept-loop permit recycling ──────────────────────────────────────────────

/// Sequential short-lived connections must all be served: closing a
/// connection releases its concurrency permit back to the accept loop.
#[tokio::test(flavor = "multi_thread")]
async fn sequential_connections_recycle_permits() {
    let sock = tmp_sock("recycle");
    let state = make_state();
    let sp = sock.clone();
    let s = state.clone();
    tokio::spawn(async move {
        let _ = server::serve(sp, s).await;
    });

    for id in 0..10u64 {
        let mut stream = connect_with_retry(&sock).await;
        let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"version","params":{{}}}}"#);
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(b"\n").await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&line).expect("response must be valid JSON");
        assert_eq!(v["id"], id, "connection {id} was not served");
        // Dropping the stream closes the connection and frees the permit.
    }
}

/// Connections without the token, however many, do not take the places of
/// clients that have it.
#[tokio::test(flavor = "multi_thread")]
async fn connections_without_the_token_do_not_keep_a_client_out() {
    use std::time::Duration;
    let sock = tmp_sock("strangers");
    let mut waiting = vec![start_and_connect(&sock, make_state()).await];
    for _ in 0..server::MAX_CONCURRENT_CLIENTS + server::MAX_UNAUTHENTICATED_CLIENTS + 10 {
        waiting.push(UnixStream::connect(&sock).await.unwrap());
    }
    // Shorter than the time the server gives a stranger, so only a place of
    // its own can let the client in.
    let answer = tokio::time::timeout(server::AUTH_TIMEOUT / 2, async {
        let mut stream = BufReader::new(connect_with_retry(&sock).await);
        round_trip(
            &mut stream,
            r#"{"jsonrpc":"2.0","id":7,"method":"version"}"#,
        )
        .await
    });
    let v = answer.await.expect("the client was kept out");
    assert_eq!(v["id"], 7, "{v}");

    // The first connection had shown the token and is not one of those that
    // were closed.
    let mut first = BufReader::new(waiting.remove(0));
    let v = round_trip(&mut first, r#"{"jsonrpc":"2.0","id":8,"method":"version"}"#).await;
    assert_eq!(v["id"], 8, "{v}");
    // The number of the others is limited: the oldest one was closed.
    let mut rest = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_end(&mut waiting[0], &mut rest),
    )
    .await
    .expect("the oldest connection is still open")
    .unwrap();
}

/// No more than `MAX_CONCURRENT_CLIENTS` authenticated connections are served
/// at once; the next one is served when one of them closes.
#[tokio::test(flavor = "multi_thread")]
async fn one_connection_over_the_limit_waits_for_a_place() {
    let sock = tmp_sock("limit");
    let mut open = vec![BufReader::new(start_and_connect(&sock, make_state()).await)];
    while open.len() < server::MAX_CONCURRENT_CLIENTS {
        open.push(BufReader::new(connect_with_retry(&sock).await));
    }
    let request = padded_request(1, "version", "", 100);
    for stream in &mut open {
        let v = round_trip(stream, &request).await;
        assert!(v["result"].is_object(), "{v}");
    }

    let mut next = BufReader::new(connect_with_retry(&sock).await);
    let mut answer = std::pin::pin!(round_trip(&mut next, &request));
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut answer).await;
    assert!(early.is_err(), "served over the limit: {early:?}");
    drop(open.pop());
    let v = tokio::time::timeout(std::time::Duration::from_secs(20), answer)
        .await
        .expect("a freed place is used");
    assert!(v["result"].is_object(), "{v}");
}
