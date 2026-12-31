//! Every failure the plugin reports, with its stable code (E0250–E0259).

use std::path::PathBuf;

/// Why a request was refused or failed. The text reaches the agent. It does
/// not repeat arguments or variables of the request, which can hold secrets:
/// the host records it too.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// ENTANGLE-E0250: `docker.toml` exists but cannot be used. Every
    /// operation is refused until it is fixed.
    #[error("ENTANGLE-E0250: the Docker plugin's configuration {path} cannot be used: {reason}")]
    Config {
        /// The configuration file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },

    /// ENTANGLE-E0251: the request is not one the plugin understands.
    #[error("ENTANGLE-E0251: bad request: {0} (send {{\"op\":\"help\"}} for the operations)")]
    BadRequest(String),

    /// ENTANGLE-E0252: the image is not in the operator's allowlist.
    #[error("ENTANGLE-E0252: image {image:?} is not in `images` of {config}")]
    ImageNotAllowed {
        /// The image asked for.
        image: String,
        /// The configuration file that lists the allowed images.
        config: PathBuf,
    },

    /// ENTANGLE-E0253: a changing operation on a container that this plugin
    /// did not create.
    #[error(
        "ENTANGLE-E0253: container {0:?} was not created by this plugin; only its own \
         containers can be changed"
    )]
    NotOwned(String),

    /// ENTANGLE-E0254: a mount that the configuration does not allow.
    #[error("ENTANGLE-E0254: mount {name:?} refused: {reason}")]
    Mount {
        /// The mount's name (or its source, for an existing container).
        name: String,
        /// Why.
        reason: String,
    },

    /// ENTANGLE-E0255: the Docker socket cannot be reached.
    #[error("ENTANGLE-E0255: cannot talk to Docker at {socket}: {reason}")]
    Unreachable {
        /// The socket path.
        socket: PathBuf,
        /// The underlying error.
        reason: String,
    },

    /// ENTANGLE-E0256: Docker answered with an error.
    #[error("ENTANGLE-E0256: Docker refused to {action} (HTTP {status}): {message}")]
    Docker {
        /// What was attempted.
        action: String,
        /// The HTTP status.
        status: u16,
        /// Docker's message.
        message: String,
    },

    /// ENTANGLE-E0257: Docker's answer is malformed or larger than allowed.
    #[error("ENTANGLE-E0257: unusable answer from Docker: {0}")]
    BadResponse(String),

    /// ENTANGLE-E0258: `max_containers` is reached.
    #[error(
        "ENTANGLE-E0258: this plugin already has {count} containers (max_containers = {max}); \
         remove one first"
    )]
    TooMany {
        /// Containers that exist now.
        count: usize,
        /// The configured limit.
        max: usize,
    },

    /// ENTANGLE-E0259: the current configuration does not allow this
    /// operation.
    #[error("ENTANGLE-E0259: not allowed by the plugin's configuration: {0}")]
    Policy(String),
}

impl Error {
    /// What the daemon's log gets. Docker's own message can quote the command
    /// of a container, and the caller has the full text, so it is the code
    /// alone, except for a mistake of the operator.
    pub fn log_line(&self) -> String {
        let text = self.to_string();
        match (self, text.split_once(':')) {
            (Self::Config { .. }, _) | (_, None) => text,
            (_, Some((code, _))) => format!("request failed with {code}"),
        }
    }

    /// The reason a request is not valid, without the values it contains.
    /// serde quotes them, so only its fixed words are passed on.
    pub fn invalid_json(e: &serde_json::Error) -> Self {
        let text = e.to_string();
        if !e.is_data() || text.starts_with("missing field") || text.starts_with("duplicate field")
        {
            return Self::BadRequest(text);
        }
        let kind = [
            "invalid type",
            "invalid value",
            "invalid length",
            "unknown field",
            "unknown variant",
        ]
        .into_iter()
        .find(|k| text.starts_with(k))
        .unwrap_or("not a valid request");
        // What was expected is written last and comes from the types.
        Self::BadRequest(match text.rsplit_once(", expected ") {
            Some((_, expected)) if !text.ends_with("there are no fields") => {
                format!("{kind}, expected {expected}")
            }
            _ => kind.to_owned(),
        })
    }
}
