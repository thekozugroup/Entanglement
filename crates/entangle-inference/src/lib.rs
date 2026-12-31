//! Client for an OpenAI-compatible inference server that runs on the same
//! machine as the daemon (llama.cpp server, Ollama, vLLM, LM Studio, ...).
//! It is the executing side of workload A (spec §7.0): one request goes to
//! `POST /v1/chat/completions` with `stream: true`, and the generated text is
//! handed to the caller piece by piece.
//!
//! The adapter runs inside the daemon and the request comes from a peer, so
//! it limits what one request can cost:
//!
//! | Limit | Setting |
//! |---|---|
//! | Destination | a literal loopback IP address, dialled directly: no name lookup, no proxy, no redirect |
//! | Server | on Linux: run by root, by the user of this process or by [`InferenceConfig::server_uid`] |
//! | Models | only those named in [`InferenceConfig::models`]; the request cannot name one |
//! | Requests at once | [`InferenceConfig::max_concurrent`]; a further one is refused, not queued |
//! | Request size | [`InferenceConfig::max_request_bytes`] |
//! | Response size | [`InferenceConfig::max_response_bytes`], and [`MAX_EVENT_BYTES`] per event |
//! | Generated tokens | [`InferenceConfig::max_tokens`] (the server has to honour it) |
//! | Time | the smaller of [`InferenceConfig::timeout`] and [`Call::timeout`] |
//!
//! Each request has its own TCP connection. Dropping the future of
//! [`InferenceAdapter::run`] closes it, which is how a caller stops a
//! generation. Most servers stop generating when the connection closes; one
//! that does not keeps the GPU busy until it is done.
//!
//! Prompts and generated text are never logged and never part of an
//! [`InferenceError`]. That includes the text of an error response, because
//! servers quote the prompt in it.
//!
//! Not covered: servers that need an API key, HTTPS, tool calls, images, and
//! reasoning text that a server sends outside `content` (it is dropped).
//! The user that runs the server is checked on Linux only.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod adapter;
mod config;
mod error;
#[cfg(target_os = "linux")]
mod owner;
mod request;
mod sse;

pub use adapter::{Call, Completion, Finish, InferenceAdapter};
pub use config::{
    InferenceConfig, DEFAULT_ENDPOINT, MAX_CONCURRENT_RANGE, MAX_MODELS, MAX_MODEL_NAME_BYTES,
    MAX_REQUEST_BYTES_RANGE, MAX_RESPONSE_BYTES_RANGE, MAX_TOKENS_RANGE, TIMEOUT_SECS_RANGE,
};
pub use error::InferenceError;
pub use sse::MAX_EVENT_BYTES;

/// Domain string at the start of the hash input of [`model_digest`].
pub const DIGEST_DOMAIN: &str = "entangle.inference.model.v1";

/// Version of the adapter's behaviour: the request format it accepts and what
/// it sends as output. It is part of [`model_digest`], so change it whenever
/// one of the two changes.
pub const ADAPTER_VERSION: &str = "1";

/// BLAKE3 over [`DIGEST_DOMAIN`], the model name and [`ADAPTER_VERSION`],
/// each preceded by its length as a little-endian `u64`.
///
/// It identifies what the operator configured. It says nothing about the
/// weights: the server decides what it runs under a model name.
pub fn model_digest(model: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for part in [DIGEST_DOMAIN, model, ADAPTER_VERSION] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_separates_models_and_covers_domain_and_version() {
        let mut input = Vec::new();
        for part in ["entangle.inference.model.v1", "llama", "1"] {
            input.extend_from_slice(&(part.len() as u64).to_le_bytes());
            input.extend_from_slice(part.as_bytes());
        }
        assert_eq!(model_digest("llama"), *blake3::hash(&input).as_bytes());
        assert_ne!(model_digest("llama"), model_digest("llama1"));
    }
}
