//! The adapter itself: one HTTP request per call.

use crate::config::InferenceConfig;
use crate::error::InferenceError;
use crate::request::{build_body, json_error};
use crate::sse::{Sse, MAX_EVENT_BYTES};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::header::{ACCEPT, CONNECTION, CONTENT_TYPE, HOST};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const CHAT_PATH: &str = "/v1/chat/completions";

/// Read buffer of a connection. It also limits the header of the response.
const HTTP_BUFFER_BYTES: usize = 64 * 1024;

/// Sends requests to one local inference server. See the crate documentation
/// for the limits.
#[derive(Debug)]
pub struct InferenceAdapter {
    config: InferenceConfig,
    addr: SocketAddr,
    slots: Semaphore,
    /// The users whose server gets the requests.
    #[cfg(target_os = "linux")]
    server_uids: Vec<u32>,
}

/// One request.
#[derive(Clone, Copy)]
pub struct Call<'a> {
    /// The model to use, one of [`InferenceAdapter::models`].
    pub model: &'a str,
    /// The request: a JSON object with `prompt` (a string) or `messages` (a
    /// list of `{"role": "system"|"user"|"assistant", "content": string}`),
    /// and optionally `max_tokens`, `temperature` and `top_p`. Any other key
    /// is refused.
    pub input: &'a [u8],
    /// Largest piece of output to hand over at once. Longer text is split.
    pub max_chunk_bytes: usize,
    /// Time the caller gives this request; the configured limit applies too.
    pub timeout: Duration,
}

/// Leaves out the input, which contains the prompt.
impl std::fmt::Debug for Call<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("model", &self.model)
            .field("input_bytes", &self.input.len())
            .field("max_chunk_bytes", &self.max_chunk_bytes)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// A request that ran to its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    /// Bytes of generated text handed to the caller.
    pub output_bytes: u64,
    /// Why the server stopped. The text is complete only with
    /// [`Finish::Stop`].
    pub finish: Finish,
}

/// Why a generation ended, as the server reports it (`finish_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finish {
    /// The model ended its answer.
    Stop,
    /// The text is cut off at the token limit: `max_tokens` of the request,
    /// [`InferenceConfig::max_tokens`] or the context of the model. It can be
    /// empty if the model used up the limit for reasoning text.
    Length,
    /// The server gave another reason, for example a content filter, or none.
    Other,
}

impl Finish {
    /// `None` for an empty string, which some servers send in every event.
    fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            "" => None,
            "stop" => Some(Self::Stop),
            "length" => Some(Self::Length),
            _ => Some(Self::Other),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Length => "length",
            Self::Other => "other",
        }
    }
}

impl InferenceAdapter {
    /// Check `config` and create the adapter. It does not contact the server.
    pub fn new(config: InferenceConfig) -> Result<Self, InferenceError> {
        let addr = config.validate()?;
        Ok(Self {
            slots: Semaphore::new(config.max_concurrent),
            #[cfg(target_os = "linux")]
            server_uids: [0, rustix::process::geteuid().as_raw()]
                .into_iter()
                .chain(config.server_uid)
                .collect(),
            addr,
            config,
        })
    }

    /// The models this node offers, in the configured order.
    pub fn models(&self) -> &[String] {
        &self.config.models
    }

    /// Run one request and pass the generated text to `send`, in order and in
    /// pieces of at most [`Call::max_chunk_bytes`].
    ///
    /// The next piece is read only when the future `send` returned is done, so
    /// a slow caller slows the server down. If that future returns an error,
    /// the request stops with [`InferenceError::OutputClosed`].
    ///
    /// Text may have been handed over before an error is returned.
    ///
    /// To stop a request, drop the returned future: that closes the
    /// connection to the server and frees the slot.
    pub async fn run<F, Fut>(
        &self,
        call: Call<'_>,
        mut send: F,
    ) -> Result<Completion, InferenceError>
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        if !self.config.models.iter().any(|m| m == call.model) {
            return Err(InferenceError::ModelNotOffered);
        }
        let mut record = CallRecord::new(&call);
        let result = self.run_admitted(call, &mut send, &mut record.output).await;
        record.outcome = match &result {
            Ok(finish) => {
                record.finish = Some(*finish);
                "ok".to_owned()
            }
            Err(e) => e.to_string(),
        };
        result.map(|finish| Completion {
            output_bytes: record.output,
            finish,
        })
    }

    async fn run_admitted<F, Fut>(
        &self,
        call: Call<'_>,
        send: &mut F,
        output_bytes: &mut u64,
    ) -> Result<Finish, InferenceError>
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        let limit = self.config.max_request_bytes;
        if call.input.len() > limit {
            return Err(InferenceError::RequestTooLarge {
                limit,
                actual: call.input.len(),
            });
        }
        // Taken before the request is parsed: parsing needs memory too.
        let _slot = self.slots.try_acquire().map_err(|_| InferenceError::Busy {
            max: self.config.max_concurrent,
        })?;
        let body = build_body(call.input, call.model, self.config.max_tokens)?;
        let timeout = call.timeout.min(self.config.timeout);
        let exchange = self.exchange(body, call.max_chunk_bytes.max(1), send, output_bytes);
        tokio::time::timeout(timeout, exchange)
            .await
            .unwrap_or(Err(InferenceError::Timeout {
                ms: timeout.as_millis(),
            }))
    }

    async fn exchange<F, Fut>(
        &self,
        body: Vec<u8>,
        max_chunk: usize,
        send: &mut F,
        output_bytes: &mut u64,
    ) -> Result<Finish, InferenceError>
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        let unavailable = |e: &dyn std::fmt::Display| InferenceError::Unavailable {
            reason: e.to_string(),
        };
        let tcp = TcpStream::connect(self.addr)
            .await
            .map_err(|e| unavailable(&e))?;
        #[cfg(target_os = "linux")]
        self.check_owner(&tcp).await?;
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(HTTP_BUFFER_BYTES)
            .handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| unavailable(&e))?;
        // The set aborts the connection task when this future is dropped, for
        // whatever reason, and the task owns the socket.
        let mut connection_task = JoinSet::new();
        connection_task.spawn(connection);

        let request = Request::builder()
            .method(Method::POST)
            .uri(CHAT_PATH)
            .header(HOST, self.addr.to_string())
            .header(CONNECTION, "close")
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "text/event-stream")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| unavailable(&e))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| unavailable(&e))?;
        if response.status() != hyper::StatusCode::OK {
            return Err(InferenceError::Status {
                status: response.status().as_u16(),
            });
        }
        let is_event_stream = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"));
        if !is_event_stream {
            return Err(bad_response("it is not an event stream"));
        }

        let mut body = response.into_body();
        let mut sse = Sse::default();
        let mut left = self.config.max_response_bytes;
        let mut finish = None;
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                // The text is complete, see below.
                Err(_) if finish.is_some() => break,
                Err(e) => return Err(bad_response(format!("reading it failed: {e}"))),
            };
            let Ok(data) = frame.into_data() else {
                continue; // trailers
            };
            left = left
                .checked_sub(data.len())
                .ok_or(InferenceError::ResponseTooLarge {
                    limit: self.config.max_response_bytes,
                })?;
            for byte in data {
                let event = sse.feed(byte).map_err(|_| {
                    bad_response(format!("an event is longer than {MAX_EVENT_BYTES} bytes"))
                })?;
                let Some(event) = event else { continue };
                if event == b"[DONE]" {
                    return Ok(finish.unwrap_or(Finish::Other));
                }
                let (text, reason) = parse_event(&event)?;
                finish = reason.or(finish);
                for piece in pieces(&text, max_chunk) {
                    send(piece.to_vec())
                        .await
                        .map_err(|reason| InferenceError::OutputClosed { reason })?;
                    *output_bytes += piece.len() as u64;
                }
            }
        }
        // Some servers close the connection after the last token instead of
        // sending `[DONE]`, some of them without ending a chunked body. Without
        // `[DONE]` or a `finish_reason` the connection broke off.
        finish.ok_or_else(|| bad_response("it ended before the generation was complete"))
    }

    /// Refuse a server that another user of this machine runs, before it gets
    /// the prompt.
    #[cfg(target_os = "linux")]
    async fn check_owner(&self, tcp: &TcpStream) -> Result<(), InferenceError> {
        let refused = |reason: String| InferenceError::UntrustedServer { reason };
        let (server, allowed) = (self.addr, self.server_uids.clone());
        let client = tcp.local_addr().map_err(|e| refused(e.to_string()))?;
        tokio::task::spawn_blocking(move || crate::owner::check(server, client, &allowed))
            .await
            .map_err(|e| refused(e.to_string()))?
            .map_err(refused)
    }
}

fn bad_response(reason: impl Into<String>) -> InferenceError {
    InferenceError::BadResponse {
        reason: reason.into(),
    }
}

/// The text of a chat completion event, and why the generation ended if this
/// event ends it.
fn parse_event(event: &[u8]) -> Result<(String, Option<Finish>), InferenceError> {
    #[derive(Deserialize)]
    struct Event {
        /// Empty in the event that carries the token counts.
        #[serde(default)]
        choices: Vec<Choice>,
        error: Option<serde::de::IgnoredAny>,
    }
    #[derive(Deserialize)]
    struct Choice {
        #[serde(default)]
        index: u32,
        delta: Option<Delta>,
        finish_reason: Option<String>,
    }
    #[derive(Deserialize)]
    struct Delta {
        content: Option<String>,
    }
    let event: Event = serde_json::from_slice(event)
        .map_err(|e| bad_response(format!("invalid event: {}", json_error(&e))))?;
    if event.error.is_some() {
        return Err(bad_response(
            "the server reported an error during the generation; see its log",
        ));
    }
    // The request asks for one choice.
    let Some(choice) = event.choices.into_iter().find(|c| c.index == 0) else {
        return Ok((String::new(), None));
    };
    let text = choice.delta.and_then(|d| d.content).unwrap_or_default();
    let finish = choice.finish_reason.as_deref();
    Ok((text, finish.and_then(Finish::from_reason)))
}

/// Split `text` into pieces of at most `max` bytes, between characters unless
/// a single character is longer than `max`.
fn pieces(text: &str, max: usize) -> impl Iterator<Item = &[u8]> {
    let mut start = 0;
    std::iter::from_fn(move || {
        if start == text.len() {
            return None;
        }
        let limit = start.saturating_add(max).min(text.len());
        let end = match text.floor_char_boundary(limit) {
            end if end > start => end,
            _ => limit,
        };
        let piece = &text.as_bytes()[start..end];
        start = end;
        Some(piece)
    })
}

/// Writes one log line when a request ends, also when its future is dropped.
/// It holds sizes only, never text of the request or of the response.
struct CallRecord {
    model: String,
    input: usize,
    output: u64,
    started: Instant,
    outcome: String,
    /// Set when the outcome is `ok`.
    finish: Option<Finish>,
}

impl CallRecord {
    fn new(call: &Call<'_>) -> Self {
        Self {
            model: call.model.to_owned(),
            input: call.input.len(),
            output: 0,
            started: Instant::now(),
            outcome: "cancelled".to_owned(),
            finish: None,
        }
    }
}

impl Drop for CallRecord {
    fn drop(&mut self) {
        tracing::info!(
            target: "entangle::inference",
            model = %self.model,
            input_bytes = self.input,
            output_bytes = self.output,
            elapsed_ms = self.started.elapsed().as_millis() as u64,
            outcome = %self.outcome,
            finish = self.finish.map(Finish::as_str),
            "inference request ended"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_keep_the_limit_and_the_text() {
        let text = "aé🐈b";
        for max in 1..=10 {
            let got: Vec<&[u8]> = pieces(text, max).collect();
            assert!(got.iter().all(|p| !p.is_empty() && p.len() <= max));
            assert_eq!(got.concat(), text.as_bytes());
            if max >= 4 {
                assert!(got.iter().all(|p| std::str::from_utf8(p).is_ok()), "{max}");
            }
        }
        assert_eq!(pieces("", 4).count(), 0);
        assert_eq!(pieces("ab", usize::MAX).count(), 1);
    }

    #[test]
    fn events_without_text_are_accepted() {
        for (event, expected) in [
            (r#"{"choices":[{"delta":{"content":"x"}}]}"#, ("x", None)),
            (
                r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":null},"finish_reason":null}]}"#,
                ("", None),
            ),
            (
                r#"{"choices":[{"index":0,"delta":{"content":"x"},"finish_reason":""}]}"#,
                ("x", None),
            ),
            (
                r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
                ("", Some(Finish::Stop)),
            ),
            (
                r#"{"choices":[{"index":0,"delta":{},"finish_reason":"length"}]}"#,
                ("", Some(Finish::Length)),
            ),
            (
                r#"{"choices":[{"index":0,"delta":{},"finish_reason":"content_filter"}]}"#,
                ("", Some(Finish::Other)),
            ),
            (r#"{"choices":[],"usage":{"total_tokens":3}}"#, ("", None)),
            (
                r#"{"choices":[{"index":1,"delta":{"content":"y"},"finish_reason":"stop"}]}"#,
                ("", None),
            ),
        ] {
            let (text, finish) = parse_event(event.as_bytes()).unwrap();
            assert_eq!((text.as_str(), finish), expected, "{event}");
        }
    }

    /// The tests cannot start a server as another user, so this one changes
    /// which users are accepted.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_server_of_another_user_does_not_get_the_request() {
        use tokio::io::AsyncReadExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut adapter = InferenceAdapter::new(InferenceConfig {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            models: vec!["m".into()],
            server_uid: Some(u32::MAX),
            ..InferenceConfig::default()
        })
        .unwrap();
        let own = rustix::process::geteuid().as_raw();
        assert_eq!(adapter.server_uids, [0, own, u32::MAX]);
        adapter.server_uids = vec![u32::MAX];
        let call = Call {
            model: "m",
            input: br#"{"prompt":"hi"}"#,
            max_chunk_bytes: 1024,
            timeout: Duration::from_secs(30),
        };
        let err = adapter.run(call, |_| async { Ok(()) }).await.unwrap_err();
        assert!(
            err.to_string().starts_with("ENTANGLE-E0594") && err.to_string().contains("server_uid"),
            "{err}"
        );
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        // The adapter has closed the connection; an error is a reset.
        let _ = tcp.read_to_end(&mut received).await;
        assert!(received.is_empty(), "the server got {received:?}");
    }
}
