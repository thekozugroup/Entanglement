/// Errors returned by [`crate::Client`] operations.
#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    /// An I/O error occurred on the underlying Unix-domain socket.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// The response could not be serialised or deserialised as JSON.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    /// The daemon returned a JSON-RPC error object.
    #[error("rpc {code}: {message}")]
    Rpc {
        /// JSON-RPC error code (e.g. `-32601` for method-not-found).
        code: i32,
        /// Human-readable error message from the server.
        message: String,
        /// The error's machine-readable fields, when the daemon sent any.
        data: Option<crate::methods::ErrorData>,
    },

    /// The socket file does not exist, or nobody listens on it; the daemon is
    /// not running.
    #[error("daemon not running at {0}")]
    DaemonNotRunning(std::path::PathBuf),

    /// Connecting to the daemon timed out after the given duration.
    #[error("connect timeout after {timeout:?} to {socket}")]
    ConnectTimeout {
        /// The socket the client tried to connect to.
        socket: std::path::PathBuf,
        /// How long it waited before giving up.
        timeout: std::time::Duration,
    },

    /// The response did not conform to the expected JSON-RPC 2.0 structure.
    #[error("malformed response: {0}")]
    Malformed(String),

    /// `ENTANGLE-E0603`: the response is not the JSON-RPC 2.0 answer to the
    /// request: another version, another id, or both a result and an error.
    #[error("ENTANGLE-E0603: not the response to this request: {0}")]
    Envelope(String),

    /// `ENTANGLE-E0604`: the request is longer than the daemon accepts for
    /// its method (see [`crate::limits`]). Nothing was sent.
    #[error(
        "ENTANGLE-E0604: the {method} request is {size} bytes; the limit for this method is \
         {limit} bytes"
    )]
    RequestTooLarge {
        /// The method that was called.
        method: String,
        /// Length of the encoded request line.
        size: usize,
        /// The method's limit.
        limit: usize,
    },
}
