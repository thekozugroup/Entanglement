//! Settings of the adapter and their checks.

use crate::error::InferenceError;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::time::Duration;

/// Default endpoint: the default port of the llama.cpp server.
pub const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8080";
/// Most models one node can offer.
pub const MAX_MODELS: usize = 64;
/// Longest accepted model name.
pub const MAX_MODEL_NAME_BYTES: usize = 256;
/// Accepted values of [`InferenceConfig::max_concurrent`].
pub const MAX_CONCURRENT_RANGE: RangeInclusive<usize> = 1..=64;
/// Accepted values of [`InferenceConfig::max_request_bytes`]. A stream accepts
/// at most 16 MiB of input.
pub const MAX_REQUEST_BYTES_RANGE: RangeInclusive<usize> = 1024..=16 * 1024 * 1024;
/// Accepted values of [`InferenceConfig::max_response_bytes`].
pub const MAX_RESPONSE_BYTES_RANGE: RangeInclusive<usize> = 1024..=256 * 1024 * 1024;
/// Accepted values of [`InferenceConfig::max_tokens`].
pub const MAX_TOKENS_RANGE: RangeInclusive<u32> = 1..=1_000_000;
/// Accepted values of [`InferenceConfig::timeout`], in seconds. A stream runs
/// for at most one hour.
pub const TIMEOUT_SECS_RANGE: RangeInclusive<u64> = 1..=3600;

/// Settings of an [`InferenceAdapter`](crate::InferenceAdapter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferenceConfig {
    /// Base address of the server: `http://<loopback IP>:<port>`, optionally
    /// followed by `/v1`.
    pub endpoint: String,
    /// Names of the models this node offers, as the server knows them.
    pub models: Vec<String>,
    /// Requests that may run at once.
    pub max_concurrent: usize,
    /// Largest accepted request.
    pub max_request_bytes: usize,
    /// Most bytes read from the server per request, without the HTTP header.
    /// An event is a few hundred bytes for each token.
    pub max_response_bytes: usize,
    /// Most tokens a request may ask for; also what a request that does not
    /// say gets. Some servers refuse a request if the prompt and this number
    /// together exceed the context of the model.
    pub max_tokens: u32,
    /// Longest time one request may take, including the time the caller needs
    /// to accept the output.
    pub timeout: Duration,
    /// User that runs the server, if it is neither root nor the user of this
    /// process. A server of any other user gets no request. Checked on Linux
    /// only.
    pub server_uid: Option<u32>,
}

impl Default for InferenceConfig {
    /// Two requests at once, 1 MiB in, 16 MiB out, 4096 tokens, 10 minutes.
    /// There is no default model, so the default is not a valid configuration.
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            models: Vec::new(),
            max_concurrent: 2,
            max_request_bytes: 1024 * 1024,
            max_response_bytes: 16 * 1024 * 1024,
            max_tokens: 4096,
            timeout: Duration::from_secs(600),
            server_uid: None,
        }
    }
}

impl InferenceConfig {
    /// Check every setting; returns the address to connect to.
    pub fn validate(&self) -> Result<SocketAddr, InferenceError> {
        let addr = parse_endpoint(&self.endpoint)?;
        check_models(&self.models)?;
        let size = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let sizes = |r: RangeInclusive<usize>| size(*r.start())..=size(*r.end());
        let tokens = u64::from(*MAX_TOKENS_RANGE.start())..=u64::from(*MAX_TOKENS_RANGE.end());
        for (key, value, range) in [
            (
                "max_concurrent",
                size(self.max_concurrent),
                sizes(MAX_CONCURRENT_RANGE),
            ),
            (
                "max_request_bytes",
                size(self.max_request_bytes),
                sizes(MAX_REQUEST_BYTES_RANGE),
            ),
            (
                "max_response_bytes",
                size(self.max_response_bytes),
                sizes(MAX_RESPONSE_BYTES_RANGE),
            ),
            ("max_tokens", u64::from(self.max_tokens), tokens),
            ("timeout_secs", self.timeout.as_secs(), TIMEOUT_SECS_RANGE),
        ] {
            if !range.contains(&value) {
                return Err(InferenceError::LimitOutOfRange {
                    key,
                    value,
                    min: *range.start(),
                    max: *range.end(),
                });
            }
        }
        Ok(addr)
    }
}

/// Only an IP address is accepted: a name could be made to resolve to another
/// machine after the check.
fn parse_endpoint(endpoint: &str) -> Result<SocketAddr, InferenceError> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or(InferenceError::InvalidEndpoint)?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if !matches!(path, "" | "v1" | "v1/") {
        return Err(InferenceError::InvalidEndpoint);
    }
    let addr = authority
        .parse::<SocketAddr>()
        .or_else(|_| format!("{authority}:80").parse())
        .map_err(|_| InferenceError::InvalidEndpoint)?;
    if addr.port() == 0 {
        return Err(InferenceError::InvalidEndpoint);
    }
    if !addr.ip().is_loopback() {
        return Err(InferenceError::NonLoopbackEndpoint { addr });
    }
    Ok(addr)
}

fn check_models(models: &[String]) -> Result<(), InferenceError> {
    let invalid = |reason: String| Err(InferenceError::InvalidModels { reason });
    if models.is_empty() {
        return invalid("name at least one model of the inference server".into());
    }
    if models.len() > MAX_MODELS {
        return invalid(format!(
            "{} models are named; at most {MAX_MODELS} are allowed",
            models.len()
        ));
    }
    let mut seen = HashSet::new();
    for model in models {
        if model.trim().is_empty() {
            return invalid("a model name is blank".into());
        }
        if model.len() > MAX_MODEL_NAME_BYTES {
            return invalid(format!(
                "a model name has {} bytes; at most {MAX_MODEL_NAME_BYTES} are allowed",
                model.len()
            ));
        }
        if model.chars().any(char::is_control) {
            return invalid(format!("model name {model:?} contains a control character"));
        }
        if !seen.insert(model) {
            return invalid(format!("model {model:?} is named twice"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> InferenceConfig {
        InferenceConfig {
            models: vec!["m".into()],
            ..InferenceConfig::default()
        }
    }

    #[test]
    fn only_literal_loopback_http_endpoints_are_accepted() {
        for (endpoint, addr) in [
            ("http://127.0.0.1:8080", "127.0.0.1:8080"),
            ("http://127.0.0.1:8080/", "127.0.0.1:8080"),
            ("http://127.9.9.9:1/v1", "127.9.9.9:1"),
            ("http://127.0.0.1", "127.0.0.1:80"),
            ("http://[::1]:11434/v1/", "[::1]:11434"),
            ("http://[::1]", "[::1]:80"),
        ] {
            assert_eq!(
                parse_endpoint(endpoint).unwrap().to_string(),
                addr,
                "{endpoint}"
            );
        }
        for endpoint in [
            "",
            "127.0.0.1:8080",
            "https://127.0.0.1:8080",
            "http://localhost:8080",
            "http://127.0.0.1.example.com:8080",
            "http://user:secret@127.0.0.1:8080",
            "http://127.0.0.1:0",
            "http://127.0.0.1:",
            "http://127.0.0.1:65536",
            "http://[127.0.0.1]:8080",
            "http://::1",
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080/v1?x=1",
            "http://127.0.0.1:8080#x",
            "http://127.0.0.1:8080/admin",
            "http://127.0.0.1:8080/v1/chat/completions",
            "http://127.0.0.1:8080/v1/../admin",
        ] {
            let err = parse_endpoint(endpoint).unwrap_err();
            assert!(
                matches!(err, InferenceError::InvalidEndpoint),
                "{endpoint}: {err}"
            );
            assert!(!err.to_string().contains("secret"), "{err}");
        }
        for endpoint in [
            "http://192.0.2.1:8080",
            "http://0.0.0.0:8080",
            "http://[::]:8080",
            "http://[2001:db8::1]:8080",
            "http://169.254.169.254",
        ] {
            let err = parse_endpoint(endpoint).unwrap_err();
            assert!(
                matches!(err, InferenceError::NonLoopbackEndpoint { .. }),
                "{endpoint}: {err}"
            );
        }
    }

    #[test]
    fn models_must_be_named_and_well_formed() {
        assert!(valid().validate().is_ok());
        let too_many: Vec<String> = (0..=MAX_MODELS).map(|i| i.to_string()).collect();
        for models in [
            vec![],
            vec!["  ".to_owned()],
            vec!["a\nb".to_owned()],
            vec!["x".repeat(MAX_MODEL_NAME_BYTES + 1)],
            vec!["a".to_owned(), "a".to_owned()],
            too_many,
        ] {
            let cfg = InferenceConfig { models, ..valid() };
            let err = cfg.validate().unwrap_err();
            assert!(matches!(err, InferenceError::InvalidModels { .. }), "{err}");
        }
    }

    #[test]
    fn limits_are_checked_at_both_ends() {
        type Set = fn(&mut InferenceConfig, u64);
        let cases: [(&str, Set, u64, u64); 5] = [
            (
                "max_concurrent",
                |c, v| c.max_concurrent = v as usize,
                1,
                64,
            ),
            (
                "max_request_bytes",
                |c, v| c.max_request_bytes = v as usize,
                1024,
                16 << 20,
            ),
            (
                "max_response_bytes",
                |c, v| c.max_response_bytes = v as usize,
                1024,
                256 << 20,
            ),
            ("max_tokens", |c, v| c.max_tokens = v as u32, 1, 1_000_000),
            (
                "timeout_secs",
                |c, v| c.timeout = Duration::from_secs(v),
                1,
                3600,
            ),
        ];
        for (key, set, min, max) in cases {
            for (value, ok) in [(min - 1, false), (min, true), (max, true), (max + 1, false)] {
                let mut cfg = valid();
                set(&mut cfg, value);
                match cfg.validate() {
                    Ok(_) => assert!(ok, "{key} = {value} was accepted"),
                    Err(InferenceError::LimitOutOfRange { key: named, .. }) => {
                        assert!(!ok, "{key} = {value} was refused");
                        assert_eq!(named, key);
                    }
                    Err(other) => panic!("{key} = {value}: {other}"),
                }
            }
        }
    }
}
