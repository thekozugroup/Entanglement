//! Errors of the inference adapter (`ENTANGLE-E0580`–`E0599`).
//!
//! These messages reach the peer that sent the request and the daemon's log.
//! They must not contain any part of the prompt or of the generated text.

use std::net::SocketAddr;

/// What can go wrong when the adapter is configured or runs a request.
#[derive(Debug, thiserror::Error)]
pub enum InferenceError {
    /// `ENTANGLE-E0580`: the configured endpoint is not a usable address. The
    /// value is left out, because it can contain credentials.
    #[error(
        "ENTANGLE-E0580: the inference endpoint must be `http://<loopback IP address>:<port>`, \
         optionally followed by `/v1`, for example http://127.0.0.1:8080 (a host name such as \
         `localhost`, credentials, a query and any other path are not accepted)"
    )]
    InvalidEndpoint,
    /// `ENTANGLE-E0581`: the configured endpoint is on another machine.
    #[error(
        "ENTANGLE-E0581: the inference endpoint {addr} is not a loopback address; prompts from \
         peers are sent there without encryption, so it must be in 127.0.0.0/8 or ::1"
    )]
    NonLoopbackEndpoint {
        /// The refused address.
        addr: SocketAddr,
    },
    /// `ENTANGLE-E0582`: the configured list of models is not usable.
    #[error("ENTANGLE-E0582: invalid list of inference models: {reason}")]
    InvalidModels {
        /// What is wrong with it.
        reason: String,
    },
    /// `ENTANGLE-E0583`: a configured limit is out of range.
    #[error("ENTANGLE-E0583: inference setting {key} = {value} is not in {min}..={max}")]
    LimitOutOfRange {
        /// The key in `[runtime.inference]`.
        key: &'static str,
        /// The configured value.
        value: u64,
        /// Smallest accepted value.
        min: u64,
        /// Largest accepted value.
        max: u64,
    },
    /// `ENTANGLE-E0584`: the caller asked for a model that is not configured.
    #[error("ENTANGLE-E0584: this node does not offer the requested inference model")]
    ModelNotOffered,
    /// `ENTANGLE-E0585`: the maximum number of requests is already running.
    #[error("ENTANGLE-E0585: this node is running its maximum of {max} inference request(s)")]
    Busy {
        /// The configured `max_concurrent`.
        max: usize,
    },
    /// `ENTANGLE-E0586`: the request is larger than the limit.
    #[error("ENTANGLE-E0586: the inference request has {actual} bytes; the limit is {limit}")]
    RequestTooLarge {
        /// The configured `max_request_bytes`.
        limit: usize,
        /// The size of the request.
        actual: usize,
    },
    /// `ENTANGLE-E0587`: the request is not in the format the adapter accepts.
    #[error("ENTANGLE-E0587: invalid inference request: {reason}")]
    InvalidRequest {
        /// What is wrong, without quoting the request.
        reason: String,
    },
    /// `ENTANGLE-E0588`: the server could not be reached, or it did not answer
    /// with HTTP.
    #[error("ENTANGLE-E0588: no answer from the local inference server: {reason}")]
    Unavailable {
        /// The error of the operating system or of the HTTP library.
        reason: String,
    },
    /// `ENTANGLE-E0589`: the server answered with an error status or with a
    /// redirect, which is not followed. Its text is left out, because it can
    /// quote the prompt.
    #[error("ENTANGLE-E0589: the local inference server answered with HTTP status {status}")]
    Status {
        /// The HTTP status code.
        status: u16,
    },
    /// `ENTANGLE-E0590`: the response is not a complete stream of chat
    /// completion events.
    #[error("ENTANGLE-E0590: unusable response of the local inference server: {reason}")]
    BadResponse {
        /// What is wrong, without quoting the response.
        reason: String,
    },
    /// `ENTANGLE-E0591`: the response is larger than the limit.
    #[error("ENTANGLE-E0591: the response of the local inference server exceeds {limit} bytes")]
    ResponseTooLarge {
        /// The configured `max_response_bytes`.
        limit: usize,
    },
    /// `ENTANGLE-E0592`: the request did not finish in time.
    #[error("ENTANGLE-E0592: the inference request did not finish within {ms} ms")]
    Timeout {
        /// The time limit that applied, in milliseconds.
        ms: u128,
    },
    /// `ENTANGLE-E0593`: the caller no longer takes output.
    #[error("ENTANGLE-E0593: the generated text could not be delivered: {reason}")]
    OutputClosed {
        /// The reason the caller gave.
        reason: String,
    },
    /// `ENTANGLE-E0594`: the server at the configured endpoint is run by
    /// another user of this machine, or its user could not be determined. The
    /// request was not sent.
    #[error("ENTANGLE-E0594: the request was not sent to the local inference server: {reason}")]
    UntrustedServer {
        /// What is wrong with the server.
        reason: String,
    },
}
