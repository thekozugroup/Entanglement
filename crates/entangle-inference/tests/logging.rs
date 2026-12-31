//! What the adapter writes to the log.
//!
//! This is the only test of its program. `tracing` decides once per process
//! whether a log statement is wanted. Another test that reaches the statement
//! first, on a thread without a subscriber, would switch it off here too.

use entangle_inference::{Call, InferenceAdapter, InferenceConfig};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// With every level switched on, the log has the sizes, the outcome and the
/// reason for the end, but not the text.
#[tokio::test]
async fn prompt_and_output_are_not_logged() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adapter = InferenceAdapter::new(InferenceConfig {
        endpoint: format!("http://{}", listener.local_addr().unwrap()),
        models: vec!["small".into()],
        ..InferenceConfig::default()
    })
    .unwrap();

    let text = r#"{"choices":[{"index":0,"delta":{"content":"OUTPUT-SECRET"}}]}"#;
    let end = r#"{"choices":[{"index":0,"delta":{},"finish_reason":"length"}]}"#;
    for (last, expected) in [
        (end, ["outcome=ok", "finish=\"length\""]),
        ("OUTPUT-SECRET", ["outcome=ENTANGLE-E0590", "invalid event"]),
    ] {
        let request = Call {
            model: "small",
            input: br#"{"prompt":"PROMPT-SECRET"}"#,
            max_chunk_bytes: 1024,
            timeout: Duration::from_secs(30),
        };
        tracing::info!(?request, "debug output of the call");
        let serve = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"}") {
                assert_ne!(tcp.read_buf(&mut request).await.unwrap(), 0);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n\
                 data: {text}\n\ndata: {last}\n\n"
            );
            tcp.write_all(response.as_bytes()).await.unwrap();
        };
        let (_, result) = tokio::join!(serve, adapter.run(request, |_| async { Ok(()) }));
        assert_eq!(result.is_ok(), last == end, "{result:?}");

        let text = log.take();
        for part in [
            "debug output of the call",
            "inference request ended",
            "model=small",
            "input_bytes=26",
            "output_bytes=13",
        ]
        .iter()
        .chain(&expected)
        {
            assert!(text.contains(part), "{part} is missing: {text}");
        }
        assert!(!text.contains("SECRET"), "{text}");
    }
}
