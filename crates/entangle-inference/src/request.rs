//! The request a caller sends and the body the server gets.

use crate::error::InferenceError;
use serde::{Deserialize, Serialize};

/// The request, a JSON object. `Debug` is not derived so that it cannot be
/// logged by accident.
///
/// Unknown keys are refused. In particular the request cannot contain
/// `model`, `stream`, `n` or `tools`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    /// Shorthand for one message with the role `user`.
    prompt: Option<String>,
    /// The conversation so far.
    messages: Option<Vec<Message>>,
    max_tokens: Option<u32>,
    temperature: Option<f64>,
    top_p: Option<f64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: Role,
    content: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    System,
    User,
    Assistant,
}

/// The body of `POST /v1/chat/completions`.
#[derive(Serialize)]
struct Body<'a> {
    model: &'a str,
    messages: Vec<Message>,
    stream: bool,
    max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_p: Option<f64>,
}

fn invalid(reason: impl Into<String>) -> InferenceError {
    InferenceError::InvalidRequest {
        reason: reason.into(),
    }
}

/// Where a JSON error is. serde_json quotes the offending value or key in its
/// own message, which could be a part of the prompt. It does not tell the
/// causes of a `Data` error apart in another way, so the text names them all.
pub(crate) fn json_error(e: &serde_json::Error) -> String {
    let what = match e.classify() {
        serde_json::error::Category::Data => {
            "an unknown, missing or repeated key, or a value of the wrong type"
        }
        _ => "not valid JSON",
    };
    format!("{what} at line {} column {}", e.line(), e.column())
}

/// Check `input` and turn it into the body for the server.
pub(crate) fn build_body(
    input: &[u8],
    model: &str,
    max_tokens: u32,
) -> Result<Vec<u8>, InferenceError> {
    let request: Request = serde_json::from_slice(input).map_err(|e| invalid(json_error(&e)))?;
    let messages = match (request.prompt, request.messages) {
        (Some(content), None) => vec![Message {
            role: Role::User,
            content,
        }],
        (None, Some(messages)) => messages,
        _ => return Err(invalid("give either `prompt` or `messages`")),
    };
    if messages.iter().all(|m| m.content.is_empty()) {
        return Err(invalid("the prompt is empty"));
    }
    let asked = request.max_tokens.unwrap_or(max_tokens);
    if !(1..=max_tokens).contains(&asked) {
        return Err(invalid(format!(
            "max_tokens must be from 1 to {max_tokens} on this node"
        )));
    }
    if request
        .temperature
        .is_some_and(|t| !(0.0..=2.0).contains(&t))
    {
        return Err(invalid("temperature must be from 0 to 2"));
    }
    if request.top_p.is_some_and(|p| !(0.0..=1.0).contains(&p)) {
        return Err(invalid("top_p must be from 0 to 1"));
    }
    serde_json::to_vec(&Body {
        model,
        messages,
        stream: true,
        max_tokens: asked,
        temperature: request.temperature,
        top_p: request.top_p,
    })
    .map_err(|e| invalid(json_error(&e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn body(input: &str) -> Result<Value, String> {
        build_body(input.as_bytes(), "m", 100)
            .map(|b| serde_json::from_slice(&b).unwrap())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn prompt_and_messages_become_a_chat_request() {
        assert_eq!(
            body(r#"{"prompt":"hi"}"#).unwrap(),
            json!({
                "model": "m",
                "messages": [{"role": "user", "content": "hi"}],
                "stream": true,
                "max_tokens": 100,
            })
        );
        assert_eq!(
            body(
                r#"{"messages":[{"role":"system","content":"s"},{"role":"assistant","content":"a"},
                    {"role":"user","content":"u"}],"max_tokens":5,"temperature":0.5,"top_p":1}"#
            )
            .unwrap(),
            json!({
                "model": "m",
                "messages": [
                    {"role": "system", "content": "s"},
                    {"role": "assistant", "content": "a"},
                    {"role": "user", "content": "u"},
                ],
                "stream": true,
                "max_tokens": 5,
                "temperature": 0.5,
                "top_p": 1.0,
            })
        );
    }

    #[test]
    fn the_message_covers_missing_and_repeated_keys() {
        for input in [
            r#"{"messages":[{"content":"hi"}]}"#,
            r#"{"prompt":"a","prompt":"b"}"#,
        ] {
            let err = body(input).expect_err(input);
            assert!(err.contains("missing or repeated key"), "{input}: {err}");
        }
    }

    /// The operator decides the model and the shape of the response; the
    /// request must not be able to.
    #[test]
    fn other_requests_are_refused_without_quoting_them() {
        for input in [
            "",
            "SECRET",
            "\"SECRET\"",
            "{}",
            r#"{"prompt":"SECRET","messages":[]}"#,
            r#"{"prompt":""}"#,
            r#"{"messages":[]}"#,
            r#"{"prompt":"SECRET","model":"other"}"#,
            r#"{"prompt":"SECRET","stream":false}"#,
            r#"{"prompt":"SECRET","n":8}"#,
            r#"{"prompt":"SECRET","tools":[]}"#,
            r#"{"prompt":"SECRET","SECRET":1}"#,
            r#"{"messages":"SECRET"}"#,
            r#"{"messages":[{"role":"SECRET","content":"x"}]}"#,
            r#"{"messages":[{"role":"user","content":[{"type":"SECRET"}]}]}"#,
            r#"{"prompt":"SECRET","max_tokens":0}"#,
            r#"{"prompt":"SECRET","max_tokens":101}"#,
            r#"{"prompt":"SECRET","max_tokens":"SECRET"}"#,
            r#"{"prompt":"SECRET","temperature":2.1}"#,
            r#"{"prompt":"SECRET","top_p":-0.1}"#,
        ] {
            let err = body(input).expect_err(input);
            assert!(err.contains("ENTANGLE-E0587"), "{input}: {err}");
            assert!(!err.contains("SECRET"), "{input}: {err}");
        }
    }
}
