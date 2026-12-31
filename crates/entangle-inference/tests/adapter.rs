//! The adapter against a small fake inference server on a loopback port.

use entangle_inference::{
    Call, Completion, Finish, InferenceAdapter, InferenceConfig, InferenceError, MAX_EVENT_BYTES,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

const LONG: Duration = Duration::from_secs(30);

/// Accepts connections and reads one request from each; the test writes the
/// response.
struct FakeServer {
    listener: TcpListener,
}

struct Received {
    head: String,
    body: serde_json::Value,
    tcp: TcpStream,
}

impl FakeServer {
    async fn start() -> Self {
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        }
    }

    fn config(&self) -> InferenceConfig {
        InferenceConfig {
            endpoint: format!("http://{}", self.listener.local_addr().unwrap()),
            models: vec!["small".into(), "large".into()],
            ..InferenceConfig::default()
        }
    }

    async fn receive(&self) -> Received {
        let (mut tcp, _) = self.listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        loop {
            let mut buf = [0; 4096];
            let n = tcp.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "connection closed inside the request");
            bytes.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&bytes);
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let length: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|n| n.parse().unwrap())
                })
                .expect("content-length");
            if body.len() == length {
                return Received {
                    head: head.to_owned(),
                    body: serde_json::from_str(body).unwrap(),
                    tcp,
                };
            }
        }
    }

    /// Answer one request with `response` and close the connection.
    fn answer(self, response: String) -> tokio::task::JoinHandle<(String, serde_json::Value)> {
        tokio::spawn(async move {
            let mut received = self.receive().await;
            // The adapter may stop reading before the end.
            let _ = received.tcp.write_all(response.as_bytes()).await;
            let _ = received.tcp.shutdown().await;
            (received.head, received.body)
        })
    }
}

const STREAM_HEAD: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\r\n";

fn token(text: &str) -> String {
    let event = serde_json::json!({"choices": [{"index": 0, "delta": {"content": text}}]});
    format!("data: {event}\n\n")
}

fn call(input: &[u8]) -> Call<'_> {
    Call {
        model: "small",
        input,
        max_chunk_bytes: 1024,
        timeout: LONG,
    }
}

/// Run `call` and collect the pieces.
async fn collect(
    adapter: &InferenceAdapter,
    call: Call<'_>,
) -> (Vec<String>, Result<Completion, InferenceError>) {
    let pieces = Mutex::new(Vec::new());
    let result = adapter
        .run(call, |piece| {
            pieces
                .lock()
                .unwrap()
                .push(String::from_utf8(piece).unwrap());
            std::future::ready(Ok(()))
        })
        .await;
    (pieces.into_inner().unwrap(), result)
}

/// The result for one request that the server answers with `response`.
async fn result_for(
    response: String,
    change: impl FnOnce(&mut InferenceConfig),
) -> Result<Completion, InferenceError> {
    let server = FakeServer::start().await;
    let mut config = server.config();
    change(&mut config);
    let adapter = InferenceAdapter::new(config).unwrap();
    server.answer(response);
    collect(&adapter, call(br#"{"prompt":"SECRET"}"#)).await.1
}

#[tokio::test]
async fn text_is_delivered_in_order_and_split_to_the_chunk_size() {
    let server = FakeServer::start().await;
    let adapter = InferenceAdapter::new(server.config()).unwrap();
    assert_eq!(adapter.models(), ["small", "large"]);
    let served = server.answer(format!(
        "{STREAM_HEAD}{}{}{}data: [DONE]\n\n",
        token("Hello"),
        token(""),
        token(", wörld")
    ));
    let (pieces, result) = collect(
        &adapter,
        Call {
            model: "large",
            max_chunk_bytes: 4,
            ..call(br#"{"prompt":"hi","max_tokens":7}"#)
        },
    )
    .await;
    assert_eq!(pieces, ["Hell", "o", ", w", "örl", "d"]);
    assert_eq!(
        result.unwrap(),
        Completion {
            output_bytes: 13,
            finish: Finish::Other
        },
        "`[DONE]` without a reason"
    );

    let (head, body) = served.await.unwrap();
    assert!(
        head.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
        "{head}"
    );
    assert_eq!(body["model"], "large");
    assert_eq!(body["max_tokens"], 7);
    assert_eq!(body["stream"], true);
}

const CHUNKED_HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
     Transfer-Encoding: chunked\r\n\r\n";

/// `body` as one chunk, without the empty chunk that ends a response.
fn chunk(body: &str) -> String {
    format!("{:x}\r\n{body}\r\n", body.len())
}

fn finish_event(reason: &str) -> String {
    let event = serde_json::json!({
        "choices": [{"index": 0, "delta": {}, "finish_reason": reason}],
    });
    format!("data: {event}\n\n")
}

/// The connection may close after the last token, without `[DONE]` and
/// without the end of a chunked body, but not before.
#[tokio::test]
async fn a_stream_must_be_complete() {
    let complete = token("a") + &finish_event("stop");
    for response in [
        format!("{STREAM_HEAD}{complete}"),
        format!("{CHUNKED_HEAD}{}0\r\n\r\n", chunk(&complete)),
        format!("{CHUNKED_HEAD}{}", chunk(&complete)),
    ] {
        assert_eq!(
            result_for(response.clone(), |_| {}).await.unwrap(),
            Completion {
                output_bytes: 1,
                finish: Finish::Stop
            },
            "{response}"
        );
    }
    // An empty reason does not end the generation.
    let cut_off = token("a") + &finish_event("");
    for response in [
        format!("{STREAM_HEAD}{cut_off}"),
        format!("{CHUNKED_HEAD}{}0\r\n\r\n", chunk(&cut_off)),
        format!("{CHUNKED_HEAD}{}", chunk(&cut_off)),
    ] {
        let err = result_for(response.clone(), |_| {}).await.unwrap_err();
        assert!(
            matches!(err, InferenceError::BadResponse { .. }),
            "{response}: {err}"
        );
    }
}

/// Text that is cut off at the token limit can be told from a whole answer.
#[tokio::test]
async fn the_reason_for_the_end_is_reported() {
    for (reason, finish) in [
        ("stop", Finish::Stop),
        ("length", Finish::Length),
        ("content_filter", Finish::Other),
    ] {
        // The event with the token counts comes after the reason.
        let response = format!(
            "{STREAM_HEAD}{}{}data: {{\"choices\":[]}}\n\ndata: [DONE]\n\n",
            token("a"),
            finish_event(reason)
        );
        assert_eq!(
            result_for(response, |_| {}).await.unwrap(),
            Completion {
                output_bytes: 1,
                finish
            }
        );
    }
}

/// Every refusal of a response, and that its message does not quote it.
#[tokio::test]
async fn unusable_responses_are_refused_without_quoting_them() {
    let cases = [
        (
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 6\r\n\r\nSECRET".to_owned(),
            "E0589",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n\"SECRET\""
                .to_owned(),
            "E0590",
        ),
        (format!("{STREAM_HEAD}data: SECRET\n\n"), "E0590"),
        (
            format!("{STREAM_HEAD}data: {{\"choices\":\"SECRET\"}}\n\n"),
            "E0590",
        ),
        (
            format!("{STREAM_HEAD}data: {{\"error\":{{\"message\":\"SECRET\"}}}}\n\n"),
            "E0590",
        ),
        (
            format!("{STREAM_HEAD}{}", token(&"x".repeat(MAX_EVENT_BYTES))),
            "E0590",
        ),
        ("SECRET\r\n\r\n".to_owned(), "E0588"),
        (
            format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(200_000)),
            "E0588",
        ),
    ];
    for (response, code) in cases {
        let shown = response.chars().take(80).collect::<String>();
        let err = result_for(response, |_| {}).await.unwrap_err().to_string();
        assert!(
            err.starts_with(&format!("ENTANGLE-{code}")),
            "{shown}: {err}"
        );
        assert!(!err.contains("SECRET"), "{shown}: {err}");
    }
}

/// A redirect could name any host, so the request (with the prompt) must not
/// follow it.
#[tokio::test]
async fn redirects_are_not_followed() {
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let response = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/\r\nContent-Length: 0\r\n\r\n",
        other.local_addr().unwrap()
    );
    let err = result_for(response, |_| {}).await.unwrap_err();
    assert!(
        matches!(err, InferenceError::Status { status: 307 }),
        "{err}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), other.accept())
            .await
            .is_err(),
        "the redirect target was contacted"
    );
}

#[tokio::test]
async fn the_response_size_is_limited() {
    let response = format!(
        "{STREAM_HEAD}{}data: [DONE]\n\n",
        token("0123456789").repeat(40)
    );
    let size = response.len() - STREAM_HEAD.len();
    assert!(
        result_for(response.clone(), |c| c.max_response_bytes = size)
            .await
            .is_ok()
    );
    let err = result_for(response, |c| c.max_response_bytes = size - 1)
        .await
        .unwrap_err();
    assert!(
        matches!(err, InferenceError::ResponseTooLarge { limit } if limit == size - 1),
        "{err}"
    );
}

/// Requests the adapter refuses itself never reach the server.
#[tokio::test]
async fn refused_requests_do_not_contact_the_server() {
    let server = FakeServer::start().await;
    let mut config = server.config();
    config.max_request_bytes = 1024;
    let adapter = InferenceAdapter::new(config).unwrap();
    let ok = br#"{"prompt":"hi"}"#;
    let too_large = format!(r#"{{"prompt":"{}"}}"#, "x".repeat(1024));

    let other_model = Call {
        model: "other",
        ..call(ok)
    };
    let err = collect(&adapter, other_model).await.1.unwrap_err();
    assert!(matches!(err, InferenceError::ModelNotOffered), "{err}");
    let err = collect(&adapter, call(too_large.as_bytes())).await.1;
    assert!(
        matches!(
            err,
            Err(InferenceError::RequestTooLarge { limit: 1024, .. })
        ),
        "{err:?}"
    );
    let err = collect(&adapter, call(br#"{"prompt":"hi","model":"x"}"#))
        .await
        .1;
    assert!(
        matches!(err, Err(InferenceError::InvalidRequest { .. })),
        "{err:?}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), server.listener.accept())
            .await
            .is_err(),
        "a refused request reached the server"
    );
}

#[tokio::test]
async fn a_server_that_is_not_running_is_reported() {
    let config = FakeServer::start().await.config(); // the listener is closed here
    let adapter = InferenceAdapter::new(config).unwrap();
    let err = collect(&adapter, call(br#"{"prompt":"hi"}"#)).await.1;
    assert!(
        matches!(err, Err(InferenceError::Unavailable { .. })),
        "{err:?}"
    );
}

/// The smaller of the two time limits applies, both to a silent server and to
/// a caller that does not take the output.
#[tokio::test]
async fn the_time_limit_covers_the_server_and_the_caller() {
    // The fake server has to get the whole request within this time.
    let short = Duration::from_secs(1);

    let server = FakeServer::start().await;
    let adapter = InferenceAdapter::new(server.config()).unwrap();
    let silent = tokio::spawn(async move {
        let mut received = server.receive().await;
        received.tcp.read(&mut [0; 1]).await // until the adapter hangs up
    });
    let input = br#"{"prompt":"hi"}"#;
    let started = Instant::now();
    let limited = Call {
        timeout: short,
        ..call(input)
    };
    let err = collect(&adapter, limited).await.1.unwrap_err();
    assert!(matches!(err, InferenceError::Timeout { ms: 1000 }), "{err}");
    assert!(started.elapsed() >= short);
    let read = tokio::time::timeout(LONG, silent).await.unwrap().unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

    let server = FakeServer::start().await;
    let mut config = server.config();
    config.timeout = Duration::from_secs(1);
    let adapter = InferenceAdapter::new(config).unwrap();
    server.answer(format!("{STREAM_HEAD}{}", token("a")));
    let err = adapter
        .run(call(input), |_| std::future::pending())
        .await
        .unwrap_err();
    assert!(matches!(err, InferenceError::Timeout { ms: 1000 }), "{err}");
}

/// Dropping the future is how the daemon stops a request when the stream is
/// cancelled, times out, or the peer is no longer trusted.
#[tokio::test]
async fn dropping_a_request_closes_the_connection_and_frees_the_slot() {
    let server = FakeServer::start().await;
    let mut config = server.config();
    config.max_concurrent = 1;
    let adapter = Arc::new(InferenceAdapter::new(config).unwrap());
    let (piece_tx, mut piece_rx) = mpsc::unbounded_channel();
    let running = tokio::spawn({
        let adapter = Arc::clone(&adapter);
        async move {
            let input = br#"{"prompt":"hi"}"#;
            adapter
                .run(call(input), |piece| {
                    piece_tx.send(piece).unwrap();
                    std::future::ready(Ok(()))
                })
                .await
        }
    });
    let mut received = server.receive().await;
    let head = format!("{STREAM_HEAD}{}", token("a"));
    received.tcp.write_all(head.as_bytes()).await.unwrap();
    assert_eq!(piece_rx.recv().await.unwrap(), b"a");

    // The only slot is taken: refused at once, not queued.
    let busy = collect(&adapter, call(br#"{"prompt":"hi"}"#)).await.1;
    assert!(
        matches!(busy, Err(InferenceError::Busy { max: 1 })),
        "{busy:?}"
    );

    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    let read = tokio::time::timeout(LONG, received.tcp.read(&mut [0; 1])).await;
    assert!(matches!(read, Ok(Ok(0) | Err(_))), "{read:?}");

    server.answer(format!("{STREAM_HEAD}data: [DONE]\n\n"));
    collect(&adapter, call(br#"{"prompt":"hi"}"#))
        .await
        .1
        .expect("the slot is free again");
}

/// An error of the caller stops the generation.
#[tokio::test]
async fn a_closed_output_stops_the_request() {
    let server = FakeServer::start().await;
    let adapter = InferenceAdapter::new(server.config()).unwrap();
    let (closed_tx, closed_rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut received = server.receive().await;
        let head = format!("{STREAM_HEAD}{}", token("a"));
        received.tcp.write_all(head.as_bytes()).await.unwrap();
        let read = received.tcp.read(&mut [0; 1]).await;
        closed_tx.send(matches!(read, Ok(0) | Err(_))).unwrap();
    });
    let err = adapter
        .run(call(br#"{"prompt":"hi"}"#), |_| {
            std::future::ready(Err("stream closed".to_owned()))
        })
        .await
        .unwrap_err();
    assert!(
        matches!(&err, InferenceError::OutputClosed { reason } if reason == "stream closed"),
        "{err}"
    );
    assert!(tokio::time::timeout(LONG, closed_rx)
        .await
        .unwrap()
        .unwrap());
}
