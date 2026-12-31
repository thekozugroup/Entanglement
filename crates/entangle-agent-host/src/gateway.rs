//! MCP gateway HTTP server (spec §8.3).
//!
//! A per-session HTTP/1.1 server on loopback. The agent's MCP client is
//! pointed (by the rewritten session config, see [`crate::adapters`]) at
//! `http://127.0.0.1:<port>/mcp/<server>`. Each `POST` carries one MCP
//! JSON-RPC 2.0 message or a batch (MCP "Streamable HTTP" transport, JSON
//! response mode). The gateway authenticates the bearer token, applies the
//! `before_tool` / `after_tool` hooks to `tools/call`, records an audit entry,
//! and forwards to the real downstream MCP server.
//!
//! # Behaviour contract
//!
//! * **Auth**: `Authorization: Bearer <token>` on every request, compared in
//!   constant time; otherwise `401`.
//! * **Routing**: `POST /mcp/<server>`; unknown server `404`; other methods
//!   `405` (no SSE stream is offered, so `GET` is `405` as the spec allows).
//! * **Replies**: a request gets `200 application/json`; notifications and
//!   client responses get `202` with an empty body; a batch gets a JSON array
//!   of the replies (sequentially processed), or `202` if it had none.
//! * **Notifications**: only `notifications/*` methods are forwarded. Any
//!   other id-less message is dropped; a `tools/call` without an id is shown
//!   to `before_tool` and audited as denied ("tools/call sent as
//!   notification") before it is dropped, so it can never bypass policy.
//!   Messages that are not valid JSON-RPC 2.0 get `-32600` (`ENTANGLE-E0666`)
//!   with the message's id when it is usable, else `null`.
//! * **Downstream**: stdio servers (newline-delimited JSON-RPC) launched
//!   lazily, one process per server per gateway. Request ids are remapped to
//!   gateway-unique ids so concurrent clients can never collide, and restored
//!   on the reply. A client `notifications/cancelled` is translated to the
//!   downstream id of the request it names (dropped if no single in-flight
//!   request matches), and a request that times out after it was written is
//!   cancelled downstream by the gateway. `initialize` is passed through on first use and cached;
//!   later `initialize` calls get the cached result; if the first message is
//!   not `initialize` the gateway performs the handshake itself, offering
//!   the `protocolVersion` of the latest client `initialize` (so a respawned
//!   process negotiates what the client negotiated). One process serves
//!   every client of a route, so a cached reply carries the version that
//!   process negotiated even if a later client asked for another. The whole
//!   handshake (including `notifications/initialized`, which the gateway
//!   sends itself) completes before any other message reaches a new
//!   process. A dead process is respawned on the next request.
//! * **Process tree**: on unix each downstream runs in its own process
//!   group, and killing it (shutdown, a cut-short write, an oversized
//!   message) sends SIGKILL to the whole group, so servers launched through
//!   wrappers such as `npx` or `uvx` do not outlive the session.
//! * **Server-initiated traffic** cannot be relayed to the client over this
//!   JSON-only transport. Server requests are answered by the gateway itself
//!   (`ping` with an empty result, anything else with `-32601`) so the server
//!   fails fast; server notifications are dropped (logged at debug). The
//!   client's `roots`, `sampling` and `elicitation` capabilities are removed
//!   from the `initialize` forwarded downstream, since the server could not
//!   use them through the gateway.
//! * **HTTP downstream servers** (`url` entries) are proxied over MCP
//!   Streamable HTTP: each message is `POST`ed to the server's URL with the
//!   headers from the user's own agent config (`headers`, `http_headers`,
//!   `env_http_headers`, `bearer_token_env_var`, environment references
//!   expanded) and **never** the gateway's bearer token. Replies may be
//!   `application/json` or `text/event-stream` (events are read until the
//!   response to the request id arrives). The gateway handshakes once per
//!   route like it does for stdio (`initialize` cached, its own
//!   `notifications/initialized`), keeps the `Mcp-Session-Id` the server
//!   assigns and sends it, with `MCP-Protocol-Version`, on every later
//!   request; the id is also returned to the client in the reply's
//!   `Mcp-Session-Id` header. A server that forgets the session (404) fails
//!   that request; the next one starts a new session. Every client of the
//!   route shares that session, so request ids are remapped to
//!   gateway-unique ids (restored on the reply) and a client
//!   `notifications/cancelled` is translated, exactly as for stdio; a
//!   request that times out is cancelled downstream with
//!   `notifications/cancelled` (a dropped connection is not a cancellation
//!   in Streamable HTTP). At shutdown in-flight exchanges are abandoned
//!   (they fail like requests to a killed stdio server) and the session
//!   is ended with a `DELETE`. `tools/call` goes through the same policy,
//!   audit and `after_tool` hooks as for stdio, and the request timeout and
//!   the downstream message cap apply to the whole exchange. Only `https`
//!   URLs are used, except loopback hosts (`http://127.0.0.1:…`,
//!   `http://localhost:…`); anything else is refused with `ENTANGLE-E0664`
//!   without contacting it, and so is a `"type": "sse"` entry (the
//!   deprecated HTTP+SSE transport is not proxied). Redirects are not
//!   followed. Other failures (status, content-type, bad JSON) are
//!   `ENTANGLE-E0671`.
//!   A [`HeadersHelper`](crate::HeadersHelper) in the server's settings is
//!   run before the handshake, and once more when the server answers 401 or
//!   403; if it fails, so does the request (`ENTANGLE-E0744` to `E0747`).
//!   Requests refused at the same time share one run, and the others go on
//!   meanwhile.
//! * **Connections**: at most 128 open client connections (further ones
//!   wait unaccepted); a connection that does not send a complete request
//!   head within 30 s, or sits idle that long between keep-alive requests,
//!   is closed. Both apply before authentication, so unauthenticated local
//!   processes cannot exhaust the gateway's file descriptors. See
//!   [`Gateway::with_max_connections`] and
//!   [`Gateway::with_header_read_timeout`].
//! * **Limits**: `max_in_flight` concurrent HTTP requests; the next one is
//!   answered `503` (`ENTANGLE-E0665`). Bodies over the cap get `413`
//!   (`ENTANGLE-E0667`). Each downstream request has a timeout
//!   (`ENTANGLE-E0663`) that covers writing it to the server's stdin as well
//!   as waiting for the reply. A write that is cut short (timeout or error)
//!   kills that process, so a partial line is never followed by another
//!   message; the next request starts a fresh one. A downstream message
//!   (stdout line) over 64 MiB (see
//!   [`Gateway::with_max_downstream_message_bytes`]) is not buffered: that
//!   process is killed and its in-flight requests fail with `ENTANGLE-E0663`.
//! * **Client disconnects**: once a request is accepted it is processed in
//!   its own task that holds the in-flight permit, so a client that closes
//!   the connection mid-call does not cancel it: the call still finishes,
//!   `after_tool` runs and the audit record is written.
//! * **Policy/audit**: see [`Policy`], [`GatewayHooks`], [`AuditRecord`].
//!
//! Stable codes used in HTTP/JSON-RPC bodies: E0661 policy denial, E0662
//! downstream failed to start, E0663 downstream closed/timed out/oversized,
//! E0664 HTTP downstream URL or header refused, E0665 too many requests in flight, E0666 malformed
//! JSON-RPC, E0667 body too large, E0668 unknown server/route, E0670 missing
//! or invalid bearer token, E0671 HTTP downstream protocol/status failure.
//! (E0669 is `SessionError::NotActivated`.)

use crate::adapters::McpServerSpec;
use crate::control_files::printable;
use crate::discovery::ServerSettings;
use crate::headers_helper::HelperError;
use crate::http_downstream::{HttpError, HttpTarget};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    body::Incoming,
    header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE},
    server::conn::http1,
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    convert::Infallible,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{ChildStdin, Command},
    sync::{oneshot, watch, Semaphore},
    task::{JoinHandle, JoinSet},
};

/// Maximum audit records kept in memory (oldest dropped first).
const AUDIT_CAPACITY: usize = 10_000;
/// Longest tool name stored in an audit record (the name is agent-chosen).
const AUDIT_TOOL_CAP: usize = 256;
/// Longest outcome text (deny reason, error message) stored in a record.
const AUDIT_TEXT_CAP: usize = 1024;

/// `s` cut to at most `max` bytes (on a char boundary), with a marker that
/// gives the original length, so records stay bounded whatever the agent or
/// downstream sends.
pub(crate) fn clip(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…[truncated, {} bytes]", &s[..cut], s.len())
}

/// Configuration for the MCP gateway HTTP server.
#[derive(Clone, Debug)]
pub struct GatewayConfig {
    /// Address to bind. Default is loopback on an ephemeral port.
    pub bind: SocketAddr,
    /// Opaque bearer token the agent's MCP client must present.
    ///
    /// Each session generates a fresh token (spec §8.3). Must be non-empty.
    pub bearer_token: String,
    /// Hard cap on concurrent in-flight requests per session.
    pub max_in_flight: usize,
    /// Permit binding to a non-loopback address.
    ///
    /// Default is `false` — the gateway is local-only and the bearer token
    /// is a powerful credential. Setting this to `true` is an explicit
    /// opt-in for advanced deployments (e.g. binding to a Tailscale
    /// interface address with additional access control on top).
    pub allow_non_loopback: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            bearer_token: String::new(),
            max_in_flight: 16,
            allow_non_loopback: false,
        }
    }
}

impl GatewayConfig {
    /// Validate the bind-address policy.
    ///
    /// Returns [`GatewayError::NonLoopbackBindRefused`] when `bind` is not
    /// loopback and `allow_non_loopback` is `false`.
    pub fn validate(&self) -> Result<(), GatewayError> {
        if !self.bind.ip().is_loopback() && !self.allow_non_loopback {
            return Err(GatewayError::NonLoopbackBindRefused { addr: self.bind });
        }
        Ok(())
    }
}

/// Errors emitted by the gateway.
///
/// `ENTANGLE-E0620` (the former `NotImplemented` scaffold error) is retired
/// and reserved; it is no longer emitted.
#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    /// Bind / listen failure.
    #[error("ENTANGLE-E0621: bind {addr}: {source}")]
    Bind {
        /// The address the gateway tried to bind to.
        addr: SocketAddr,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// The configured bind address is unsafe for the local-only MCP gateway.
    ///
    /// Spec §8.3 requires the gateway to bind loopback (`127.0.0.1` or `::1`).
    /// Binding a wildcard / public address would expose the bearer token to
    /// the entire network. Caller may opt out via [`GatewayConfig::allow_non_loopback`].
    #[error(
        "ENTANGLE-E0622: refusing non-loopback bind {addr} — set allow_non_loopback to override"
    )]
    NonLoopbackBindRefused {
        /// The address the gateway was asked to bind to.
        addr: SocketAddr,
    },
    /// The bearer token is empty, which would authenticate anyone.
    #[error("ENTANGLE-E0623: bearer_token must not be empty (use generate_bearer_token())")]
    EmptyBearerToken,
    /// `max_in_flight` is zero, so no request could ever be served.
    #[error("ENTANGLE-E0624: max_in_flight must be at least 1")]
    ZeroMaxInFlight,
    /// A built-in server's route name is also the name of a configured
    /// downstream server. Shares E0687 with `SessionError::BuiltinNameTaken`
    /// on purpose (same failure, caught at gateway start).
    #[error(
        "ENTANGLE-E0687: the built-in server name {name:?} is already used by an MCP server \
         in the agent's config; rename that server or run without the built-in one"
    )]
    BuiltinNameTaken {
        /// The contested route name.
        name: String,
    },
    /// A policy pattern has a shape that can never match a call.
    #[error("ENTANGLE-E0625: invalid policy pattern {pattern:?}: {reason}")]
    InvalidPolicyPattern {
        /// The pattern as given.
        pattern: String,
        /// What is wrong with it.
        reason: &'static str,
    },
}

/// Whether the gateway would use the HTTP downstream `url` (https, or plain
/// http to a loopback host, no embedded credentials). The error is the
/// reason, with no query string or credentials in it.
pub fn check_http_downstream(url: &str) -> Result<(), String> {
    crate::http_downstream::check_url(url)
}

/// Why the gateway refuses the route for `spec` (`ENTANGLE-E0664`), if it
/// does: a legacy SSE server, an unusable URL, or a header that cannot be
/// configured. Stdio servers are never refused here. The reason holds no
/// header values, query string or credentials.
pub fn check_downstream(spec: &McpServerSpec) -> Result<(), String> {
    match spec {
        McpServerSpec::Stdio { .. } => Ok(()),
        McpServerSpec::Http { url, headers } => HttpTarget::new(url, headers)
            .map(|_| ())
            .map_err(refusal_reason),
        McpServerSpec::LegacySse { .. } => Err(LEGACY_SSE_REFUSAL.to_string()),
    }
}

/// Why a `"type": "sse"` route is refused.
const LEGACY_SSE_REFUSAL: &str = "it uses the deprecated HTTP+SSE transport (\"type\": \"sse\"), \
     which the gateway does not proxy; point it at the server's Streamable HTTP endpoint \
     (\"type\": \"http\") instead";

fn refusal_reason(e: HttpError) -> String {
    match e {
        HttpError::Refused(m) => m,
        other => format!("{other:?}"),
    }
}

/// `url` without credentials, query or fragment, for showing to the user.
pub fn display_url(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => crate::http_downstream::redact_url(&u),
        Err(_) => "<invalid URL>".to_string(),
    }
}

/// Generate a fresh, opaque bearer token suitable for one MCP gateway session.
///
/// The token is 256 bits drawn from the operating system's CSPRNG
/// ([`getrandom::fill`]), rendered as 64 lowercase hex characters. Callers
/// may also use any other unguessable value.
pub fn generate_bearer_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the operating system supplies random bytes");
    hex_encode(&b)
}

fn hex_encode(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ---------------------------------------------------------------------------
// Policy, hooks, audit
// ---------------------------------------------------------------------------

/// A `tools/call` about to be (or just) forwarded.
#[derive(Clone, Debug)]
pub struct ToolCall {
    /// Gateway route (downstream server) name.
    pub server: String,
    /// The server's name in the agent's configuration when that differs, see
    /// [`ServerSettings::declared_name`].
    pub declared_server: Option<String>,
    /// Tool name from `params.name`.
    pub tool: String,
    /// `params.arguments`, or `null`.
    pub arguments: Value,
}

/// Outcome of a policy check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Forward the call.
    Allow,
    /// Refuse the call; it never reaches the downstream server.
    Deny {
        /// Human-readable reason, returned to the agent.
        reason: String,
    },
}

/// How a `tools/call` ended, as recorded in the audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditOutcome {
    /// The downstream returned a normal result.
    Ok,
    /// The downstream returned `result.isError == true`.
    ToolError,
    /// The downstream returned a JSON-RPC error.
    RpcError {
        /// JSON-RPC error code.
        code: i64,
        /// JSON-RPC error message.
        message: String,
    },
    /// Refused by the policy hook.
    Denied {
        /// Policy reason.
        reason: String,
    },
    /// The gateway could not complete the call (spawn failure, closed, timeout).
    TransportError {
        /// Description (starts with a stable `ENTANGLE-E…` code).
        message: String,
    },
}

/// Policy decision recorded in the audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    /// Allowed by `before_tool`.
    Allow,
    /// Denied by `before_tool`.
    Deny,
}

/// One structured audit entry per `tools/call`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    /// Monotonic sequence number within the gateway.
    pub seq: u64,
    /// Wall-clock time (ms since the Unix epoch) at which the call finished.
    pub timestamp_ms: u64,
    /// Downstream server name.
    pub server: String,
    /// Tool name. Names over 256 bytes are cut, with a
    /// `…[truncated, N bytes]` marker giving the original length.
    pub tool: String,
    /// Policy decision.
    pub decision: AuditDecision,
    /// Time from receipt to reply, in milliseconds.
    pub duration_ms: u64,
    /// Size of the JSON-RPC request in bytes.
    pub request_bytes: u64,
    /// Size of the JSON-RPC reply in bytes (0: the call got none).
    pub reply_bytes: u64,
    /// What happened. Reason and message texts over 1 KiB are cut the same
    /// way as `tool`.
    pub outcome: AuditOutcome,
}

/// A request the gateway answered with an error of its own before it became
/// a tool call: a bad token, an unknown server, a malformed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedRequest {
    /// The server name in the request path, when there is one.
    pub server: Option<String>,
    /// HTTP status of the answer.
    pub status: u16,
    /// Stable code (`ENTANGLE-E0670`, …).
    pub code: &'static str,
    /// Why. Holds nothing the client sent except the server name.
    pub reason: String,
}

/// Receives every audit event as it happens (see
/// [`Gateway::with_audit_sink`]). Called on the request path: must be quick
/// and must not fail the request.
pub trait AuditSink: Send + Sync + std::fmt::Debug {
    /// A finished (or denied) `tools/call`. `reply` is what the client gets.
    fn tool_call(&self, record: &AuditRecord, arguments: &Value, reply: Option<&Value>);
    /// A refused request.
    fn refused(&self, request: &RefusedRequest);
    /// Whether no further tool call can be recorded. The gateway then denies
    /// every call, so that none runs without a record.
    fn full(&self) -> bool {
        false
    }
}

/// Extension point run around every `tools/call` (spec §8.3
/// `before_tool` / `after_tool`).
pub trait GatewayHooks: Send + Sync + std::fmt::Debug {
    /// Decide whether the call may proceed. Runs before the downstream is
    /// contacted (or even started).
    fn before_tool(&self, call: &ToolCall) -> Decision;
    /// Observe the finished call. Not run for denied calls.
    fn after_tool(&self, _call: &ToolCall, _outcome: &AuditOutcome) {}
}

/// Simple per-session allow/deny policy over `server/tool` names.
///
/// Patterns: `server/tool` (exact), `server/*` (any tool of a server), `*`
/// (everything). A pattern is compared with the whole `server/tool` text, so
/// server or tool names that themselves contain `/` work (`gh/admin/*`
/// covers every tool of server `gh/admin`). No other wildcards exist;
/// [`Policy::validate`] (run by [`Gateway::start`]) refuses patterns that
/// could never match. A call is denied if any `deny` pattern matches;
/// otherwise, if `allow` is non-empty it must match one of them; an empty
/// `allow` list allows everything not denied. A server that is served under
/// another name than its configuration gives it
/// ([`ServerSettings::declared_name`]) is matched by both names.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    /// Allow patterns (empty = allow all).
    pub allow: Vec<String>,
    /// Deny patterns; take precedence over `allow`.
    pub deny: Vec<String>,
}

impl Policy {
    fn matches(pat: &str, server: &str, tool: &str) -> bool {
        if pat == "*" || pat.strip_suffix("/*") == Some(server) {
            return true;
        }
        // Exact `server/tool`, without splitting the pattern (either name
        // may contain '/').
        pat.strip_prefix(server)
            .and_then(|rest| rest.strip_prefix('/'))
            == Some(tool)
    }

    /// Why `pat` can never be a useful pattern, if it cannot.
    fn pattern_problem(pat: &str) -> Option<&'static str> {
        if pat == "*" {
            return None;
        }
        let Some((server, tool)) = pat.rsplit_once('/') else {
            return Some("expected `server/tool`, `server/*` or `*`");
        };
        if server.is_empty() || tool.is_empty() {
            return Some("the server and tool parts must not be empty");
        }
        if server.contains('*') || (tool != "*" && tool.contains('*')) {
            return Some(
                "`*` is only supported as the whole pattern or as the tool part (`server/*`)",
            );
        }
        None
    }

    /// Check that every pattern has a supported shape. A pattern such as
    /// `*/delete_file` or `fs` would otherwise silently match nothing, so a
    /// deny rule the operator relies on would never fire.
    pub fn validate(&self) -> Result<(), GatewayError> {
        for pat in self.allow.iter().chain(&self.deny) {
            if let Some(reason) = Self::pattern_problem(pat) {
                return Err(GatewayError::InvalidPolicyPattern {
                    pattern: pat.clone(),
                    reason,
                });
            }
        }
        Ok(())
    }

    /// Evaluate the policy for `server/tool`.
    pub fn evaluate(&self, server: &str, tool: &str) -> Decision {
        self.evaluate_named(server, None, tool)
    }

    fn evaluate_named(&self, server: &str, declared: Option<&str>, tool: &str) -> Decision {
        let any = |patterns: &[String]| {
            patterns.iter().any(|p| {
                Self::matches(p, server, tool)
                    || declared.is_some_and(|d| Self::matches(p, d, tool))
            })
        };
        if any(&self.deny) {
            return Decision::Deny {
                reason: format!("{server}/{tool} matches a deny rule"),
            };
        }
        if !self.allow.is_empty() && !any(&self.allow) {
            return Decision::Deny {
                reason: format!("{server}/{tool} is not in the allow list"),
            };
        }
        Decision::Allow
    }
}

impl GatewayHooks for Policy {
    fn before_tool(&self, call: &ToolCall) -> Decision {
        self.evaluate_named(&call.server, call.declared_server.as_deref(), &call.tool)
    }
}

// ---------------------------------------------------------------------------
// Downstream stdio servers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum DsError {
    /// HTTP downstream refused before contact (URL scheme, bad header).
    Unsupported(String),
    Spawn(String),
    /// The server refused the gateway's own `initialize`. `why` is the
    /// server's text: for the client, not for the audit.
    Refused {
        why: String,
        http: bool,
    },
    Closed,
    Timeout,
    /// HTTP downstream status/protocol failure.
    Http(String),
    /// The command that prints the headers of an HTTP downstream failed.
    Helper(HelperError),
    /// A downstream message over the size cap.
    Oversize(usize),
}

impl DsError {
    /// `(jsonrpc code, message)`.
    fn rpc(&self, server: &str) -> (i64, String) {
        match self {
            Self::Unsupported(why) => (
                -32004,
                format!("ENTANGLE-E0664: HTTP downstream '{server}' refused: {why}"),
            ),
            Self::Http(why) => (
                -32006,
                format!("ENTANGLE-E0671: HTTP downstream '{server}': {why}"),
            ),
            Self::Helper(e) => (-32007, format!("{e} (MCP server '{server}')")),
            Self::Oversize(max) => (
                -32003,
                format!(
                    "ENTANGLE-E0663: downstream '{server}' sent a message over the {max}-byte cap"
                ),
            ),
            Self::Spawn(e) => (
                -32002,
                format!("ENTANGLE-E0662: failed to start downstream '{server}': {e}"),
            ),
            Self::Refused { why, http } => {
                let refused = format!("initialize was refused: {why}");
                if *http {
                    Self::Http(refused).rpc(server)
                } else {
                    Self::Spawn(refused).rpc(server)
                }
            }
            Self::Closed => (
                -32003,
                format!("ENTANGLE-E0663: downstream '{server}' closed the connection"),
            ),
            Self::Timeout => (
                -32005,
                format!("ENTANGLE-E0663: downstream '{server}' timed out"),
            ),
        }
    }

    /// The message for the audit: without text that the server sent.
    fn audit_text(&self, server: &str) -> String {
        match self {
            Self::Refused { http, .. } => Self::Refused {
                why: "the server's reason is only in the reply to the agent".into(),
                http: *http,
            }
            .rpc(server),
            other => other.rpc(server),
        }
        .1
    }
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>;

/// In-flight requests by the client's id (as JSON text) -> the downstream
/// ids the gateway gave them, to translate `notifications/cancelled`.
type InflightIds = Mutex<HashMap<String, Vec<u64>>>;

fn inflight_add(map: &InflightIds, client_key: &str, id: u64) {
    map.lock()
        .entry(client_key.to_owned())
        .or_default()
        .push(id);
}

fn inflight_remove(map: &InflightIds, client_key: &str, id: u64) {
    let mut inflight = map.lock();
    if let Some(ids) = inflight.get_mut(client_key) {
        ids.retain(|i| *i != id);
        if ids.is_empty() {
            inflight.remove(client_key);
        }
    }
}

/// Translate a client `notifications/cancelled` into the downstream id
/// space. `None` when its `requestId` matches no single in-flight request
/// (finished, unknown, or ambiguous between clients).
fn remap_cancellation(map: &InflightIds, msg: &Value) -> Option<Value> {
    let key = msg.pointer("/params/requestId")?.to_string();
    let id = match map.lock().get(&key).map(Vec::as_slice) {
        Some([one]) => *one,
        _ => return None,
    };
    let mut msg = msg.clone();
    msg["params"]["requestId"] = json!(id);
    Some(msg)
}

struct StdioProc {
    name: String,
    /// Bound for writes the gateway makes on its own (replies to
    /// server-initiated requests).
    timeout: Duration,
    /// `None` once a write was cut short: nothing may follow a partial line.
    stdin: tokio::sync::Mutex<Option<ChildStdin>>,
    pending: Pending,
    /// See [`InflightIds`].
    inflight: InflightIds,
    next_id: AtomicU64,
    alive: Arc<AtomicBool>,
    init_result: Mutex<Option<Value>>,
    initialized_sent: AtomicBool,
    /// Tells the reaper task to kill the child (also fires when dropped).
    kill_tx: watch::Sender<bool>,
    /// Reaper task: owns the [`tokio::process::Child`], waits for it or
    /// kills it.
    reaper: Mutex<Option<JoinHandle<()>>>,
}

/// Registers an in-flight request (pending waiter and client-id mapping)
/// and removes both when dropped, however the request ends.
struct InFlight<'a> {
    proc: &'a StdioProc,
    id: u64,
    client_key: String,
}

impl<'a> InFlight<'a> {
    fn new(proc: &'a StdioProc, id: u64, client_id: &Value, tx: oneshot::Sender<Value>) -> Self {
        let client_key = client_id.to_string();
        proc.pending.lock().insert(id, tx);
        inflight_add(&proc.inflight, &client_key, id);
        Self {
            proc,
            id,
            client_key,
        }
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.proc.pending.lock().remove(&self.id);
        inflight_remove(&self.proc.inflight, &self.client_key, self.id);
    }
}

/// Registers an HTTP route's in-flight request under the client's id and
/// removes it when dropped, however the request ends.
struct HttpInFlight<'a> {
    route: &'a HttpRoute,
    id: u64,
    client_key: String,
}

impl<'a> HttpInFlight<'a> {
    fn new(route: &'a HttpRoute, id: u64, client_id: &Value) -> Self {
        let client_key = client_id.to_string();
        inflight_add(&route.inflight, &client_key, id);
        Self {
            route,
            id,
            client_key,
        }
    }
}

impl Drop for HttpInFlight<'_> {
    fn drop(&mut self) {
        inflight_remove(&self.route.inflight, &self.client_key, self.id);
    }
}

/// Holds the stdin lock for one line. If part of the line was written but
/// not all of it (the write future was dropped by a timeout), or the write
/// failed, dropping it poisons the process: stdin is closed and the child
/// killed, so a partial line can never be followed by another message. A
/// write dropped before any byte went out leaves nothing behind and does
/// not poison.
struct WriteSlot<'a> {
    proc: &'a StdioProc,
    stdin: tokio::sync::MutexGuard<'a, Option<ChildStdin>>,
    started: bool,
    failed: bool,
    done: bool,
}

impl Drop for WriteSlot<'_> {
    fn drop(&mut self) {
        if self.failed || (self.started && !self.done) {
            *self.stdin = None;
            let server = printable(&self.proc.name);
            tracing::warn!(%server, "write to downstream cut short; killing it");
            self.proc.start_kill();
        }
    }
}

/// Longest downstream stderr line kept for logging; the rest is discarded.
const STDERR_LINE_CAP: usize = 16 * 1024;

/// What [`read_line_capped`] does once a line passes its cap.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Overflow {
    /// Return at once (the caller abandons the stream).
    Stop,
    /// Keep reading and discard the rest of the line.
    Discard,
}

/// Read one `\n`-terminated line into `buf` (newline excluded), keeping at
/// most `max` bytes of it. Past the cap, the rest of the line is discarded
/// or reading stops, per `on_overflow`. Returns `Ok(None)` at end of input
/// with nothing read, otherwise `Ok(Some(overflowed))`.
async fn read_line_capped<R>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
    on_overflow: Overflow,
) -> std::io::Result<Option<bool>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    buf.clear();
    let mut overflowed = false;
    let mut read_any = false;
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            return Ok(read_any.then_some(overflowed));
        }
        read_any = true;
        let newline = avail.iter().position(|b| *b == b'\n');
        let chunk = newline.map_or(avail, |i| &avail[..i]);
        let room = max.saturating_sub(buf.len());
        if chunk.len() > room {
            overflowed = true;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        let used = newline.map_or(avail.len(), |i| i + 1);
        r.consume(used);
        if newline.is_some() || (overflowed && on_overflow == Overflow::Stop) {
            return Ok(Some(overflowed));
        }
    }
}

/// Upper bound for sending a `notifications/cancelled` after a timeout.
const CANCEL_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

impl StdioProc {
    fn spawn(
        name: &str,
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        cwd: Option<&camino::Utf8Path>,
        timeout: Duration,
        max_message: usize,
    ) -> Result<Arc<Self>, DsError> {
        let mut cmd = Command::new(command);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.args(args)
            .envs(env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        // Own process group, so the whole tree can be killed: servers are
        // often launched through wrappers (`npx`, `uvx`, shell scripts)
        // whose real server is a grandchild. (This also keeps a terminal's
        // Ctrl-C from reaching them; the gateway stops them itself.)
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = cmd
            .spawn()
            .map_err(|e| DsError::Spawn(format!("{command}: {e}")))?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(DsError::Spawn("child stdio unavailable".into()));
        };
        let pending: Pending = Arc::default();
        let alive = Arc::new(AtomicBool::new(true));

        // Reaper: reaps the child when it exits, or kills it on request (or
        // when the StdioProc, and with it `kill_tx`, is dropped).
        let (kill_tx, mut kill_rx) = watch::channel(false);
        let reaper = {
            let alive = alive.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = child.wait() => {}
                    // (The `Ref` returned by `wait_for` is not `Send`, so
                    // drop it inside the inner future.)
                    () = async { let _ = kill_rx.wait_for(|k| *k).await; } => {
                        // The leader is not reaped yet, so its pid still
                        // names our process group.
                        #[cfg(unix)]
                        kill_process_group(child.id());
                        let _ = child.kill().await;
                    }
                }
                alive.store(false, Ordering::Release);
            })
        };

        // stderr reader: surface as debug logs. Reads bytes, not UTF-8
        // lines: servers log whatever their libraries emit, and if this
        // reader stopped, the closed pipe would break the server's next log
        // write (EPIPE / SIGPIPE).
        {
            let name = name.to_string();
            tokio::spawn(async move {
                let mut r = BufReader::new(stderr);
                let mut buf = Vec::new();
                while let Ok(Some(_)) =
                    read_line_capped(&mut r, &mut buf, STDERR_LINE_CAP, Overflow::Discard).await
                {
                    let line = String::from_utf8_lossy(&buf);
                    tracing::debug!(server = %name, "downstream stderr: {line}");
                }
            });
        }

        let proc = Arc::new(Self {
            name: name.to_string(),
            timeout,
            stdin: tokio::sync::Mutex::new(Some(stdin)),
            pending,
            inflight: Mutex::default(),
            next_id: AtomicU64::new(1),
            alive,
            init_result: Mutex::new(None),
            initialized_sent: AtomicBool::new(false),
            kill_tx,
            reaper: Mutex::new(Some(reaper)),
        });
        // Weak: the reader must not keep the process (and its kill switch)
        // alive.
        tokio::spawn(Self::read_stdout(
            stdout,
            Arc::downgrade(&proc),
            max_message,
        ));
        Ok(proc)
    }

    /// Route responses to their waiters. Server-initiated requests cannot be
    /// relayed to the client over the JSON-only transport, but JSON-RPC
    /// requires every request to be answered: `ping` gets an empty result,
    /// anything else `-32601`, so the server fails fast instead of waiting.
    /// Server notifications are dropped.
    ///
    /// A line longer than `max_message` is not buffered: the process is
    /// killed (its waiters fail with "closed") as soon as the cap is passed.
    async fn read_stdout(
        stdout: tokio::process::ChildStdout,
        proc: std::sync::Weak<Self>,
        max_message: usize,
    ) {
        let mut r = BufReader::new(stdout);
        let mut line = Vec::new();
        // Bytes, not UTF-8 lines: one undecodable line is skipped instead of
        // ending the reader (which would mark the process dead).
        while let Ok(Some(overflowed)) =
            read_line_capped(&mut r, &mut line, max_message, Overflow::Stop).await
        {
            let Some(p) = proc.upgrade() else { return };
            if overflowed {
                tracing::warn!(
                    server = %printable(&p.name),
                    limit = max_message,
                    "downstream wrote a message over the size limit; killing it"
                );
                p.start_kill();
                break;
            }
            let Ok(v) = serde_json::from_slice::<Value>(&line) else {
                tracing::debug!(server = %p.name, "non-JSON line on downstream stdout ignored");
                continue;
            };
            match (v.get("method").and_then(Value::as_str), v.get("id")) {
                (None, Some(id)) if v.get("result").is_some() || v.get("error").is_some() => {
                    let tx = id.as_u64().and_then(|id| p.pending.lock().remove(&id));
                    if let Some(tx) = tx {
                        let _ = tx.send(v);
                    }
                }
                (Some(method), Some(id)) => {
                    let reply = if method == "ping" {
                        json!({"jsonrpc": "2.0", "id": id, "result": {}})
                    } else {
                        tracing::debug!(server = %p.name, method, "server-initiated request refused");
                        rpc_error(
                            id.clone(),
                            -32601,
                            format!(
                                "Method not found: the Entanglement MCP gateway cannot relay \
                                 server-initiated '{method}' requests to the client"
                            ),
                        )
                    };
                    // Never block the reader on stdin: the server may be
                    // waiting for its stdout to drain before it reads.
                    tokio::spawn(async move {
                        let _ = p.write_line_within(&reply, p.timeout).await;
                    });
                }
                _ => tracing::debug!(
                    server = %p.name,
                    "server notification dropped (not relayable over JSON-only transport)"
                ),
            }
        }
        if let Some(p) = proc.upgrade() {
            p.alive.store(false, Ordering::Release);
            // Dropping the senders wakes every waiter with "closed".
            p.pending.lock().clear();
        }
    }

    /// Write one newline-terminated message. Not cancel-safe on its own:
    /// see [`WriteSlot`] for what happens when it is interrupted.
    async fn write_line(&self, msg: &Value) -> Result<(), DsError> {
        let mut line = serde_json::to_vec(msg).map_err(|_| DsError::Closed)?;
        line.push(b'\n');
        let mut slot = WriteSlot {
            proc: self,
            stdin: self.stdin.lock().await,
            started: false,
            failed: false,
            done: false,
        };
        if !self.alive.load(Ordering::Acquire) {
            return Err(DsError::Closed);
        }
        let Some(w) = slot.stdin.as_mut() else {
            return Err(DsError::Closed);
        };
        let mut off = 0;
        while off < line.len() {
            match w.write(&line[off..]).await {
                Ok(n) if n > 0 => {
                    off += n;
                    slot.started = true;
                }
                _ => {
                    slot.failed = true;
                    return Err(DsError::Closed);
                }
            }
        }
        if w.flush().await.is_err() {
            slot.failed = true;
            return Err(DsError::Closed);
        }
        slot.done = true;
        Ok(())
    }

    /// [`Self::write_line`] bounded by `timeout`.
    async fn write_line_within(&self, msg: &Value, timeout: Duration) -> Result<(), DsError> {
        tokio::time::timeout(timeout, self.unless_killed(self.write_line(msg)))
            .await
            .unwrap_or(Err(DsError::Timeout))
    }

    /// Run `fut` until it ends or the process is killed. A killed process
    /// does not always close its pipes: a child of it that left the process
    /// group can still hold them.
    async fn unless_killed<T>(
        &self,
        fut: impl std::future::Future<Output = Result<T, DsError>>,
    ) -> Result<T, DsError> {
        let mut killed = self.kill_tx.subscribe();
        tokio::select! {
            // A reply that has arrived counts.
            biased;
            r = fut => r,
            () = async { let _ = killed.wait_for(|k| *k).await; } => Err(DsError::Closed),
        }
    }

    /// Send a request and wait for its response. Writing it (including
    /// waiting for the stdin lock) and waiting for the reply share one
    /// `timeout`.
    ///
    /// When the timeout expires after the request was written, the server is
    /// sent `notifications/cancelled` for it (best effort).
    async fn request(&self, mut msg: Value, timeout: Duration) -> Result<Value, DsError> {
        let orig_id = msg.get("id").cloned().unwrap_or(Value::Null);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        msg["id"] = json!(id);
        let (tx, rx) = oneshot::channel();
        // Unregistered however this future ends (reply, error, timeout, or
        // being dropped from outside).
        let _entry = InFlight::new(self, id, &orig_id, tx);
        if !self.alive.load(Ordering::Acquire) {
            return Err(DsError::Closed);
        }
        let written = AtomicBool::new(false);
        let exchange = async {
            self.write_line(&msg).await?;
            written.store(true, Ordering::Relaxed);
            rx.await.map_err(|_| DsError::Closed)
        };
        match tokio::time::timeout(timeout, self.unless_killed(exchange)).await {
            Ok(Ok(mut resp)) => {
                resp["id"] = orig_id;
                Ok(resp)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => {
                if written.load(Ordering::Relaxed) {
                    let cancel = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": id, "reason": "timed out in the Entanglement gateway"}
                    });
                    let _ = self
                        .write_line_within(&cancel, CANCEL_WRITE_TIMEOUT.min(timeout))
                        .await;
                }
                Err(DsError::Timeout)
            }
        }
    }

    /// Translate a client `notifications/cancelled` into this process's id
    /// space. `None` when its `requestId` matches no single in-flight
    /// request here (finished, unknown, or ambiguous between clients).
    fn remap_cancellation(&self, msg: &Value) -> Option<Value> {
        remap_cancellation(&self.inflight, msg)
    }

    /// Mark the process dead and tell the reaper to kill it (non-blocking).
    fn start_kill(&self) {
        self.alive.store(false, Ordering::Release);
        self.kill_tx.send_replace(true);
    }

    /// Kill the process and wait until it has exited.
    async fn kill(&self) {
        self.start_kill();
        let reaper = self.reaper.lock().take();
        if let Some(r) = reaper {
            let _ = r.await;
        }
    }
}

/// SIGKILL the process group led by `leader` (best effort).
#[cfg(unix)]
pub(crate) fn kill_process_group(leader: Option<u32>) {
    let pid = leader
        .and_then(|p| i32::try_from(p).ok())
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pid) = pid {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

/// The client's `initialize` with the capabilities removed that would make
/// the server send requests the gateway cannot relay (`roots`, `sampling`,
/// `elicitation`).
fn without_unrelayable_capabilities(init: &Value) -> Value {
    let mut init = init.clone();
    if let Some(caps) = init
        .pointer_mut("/params/capabilities")
        .and_then(Value::as_object_mut)
    {
        for k in ["roots", "sampling", "elicitation"] {
            caps.remove(k);
        }
    }
    init
}

/// Protocol version the gateway offers when it handshakes on its own and no
/// client has said which version it speaks yet.
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

struct Downstream {
    name: String,
    spec: McpServerSpec,
    timeout: Duration,
    /// See [`Gateway::with_server_settings`].
    settings: ServerSettings,
    proc: tokio::sync::Mutex<Option<Arc<StdioProc>>>,
    /// The process started last, also while its handshake still holds
    /// `proc`, and whether starting another one is over.
    started: Mutex<Started>,
    /// `protocolVersion` from the latest client `initialize`. A respawned
    /// process is handshaken with it, so its cached result carries the
    /// version the client negotiated rather than a gateway default.
    client_version: Mutex<Option<String>>,
    /// See [`Gateway::with_max_downstream_message_bytes`].
    max_message: usize,
    /// State of an HTTP (`url`) route; `None` for stdio routes.
    http: Option<HttpRoute>,
    /// A server implemented in-process (see [`crate::builtin`]); `spec` is
    /// then a placeholder that is never started.
    builtin: Option<Arc<dyn crate::builtin::BuiltinServer>>,
}

/// See [`Downstream::started`].
#[derive(Default)]
struct Started {
    proc: std::sync::Weak<StdioProc>,
    closing: bool,
}

/// One HTTP downstream: the validated target (or why it was refused) and the
/// session the gateway holds with it.
struct HttpRoute {
    target: Result<Arc<HttpTarget>, String>,
    state: tokio::sync::Mutex<HttpState>,
    /// Raised, under the lock of `state`, whenever the session or its headers
    /// were renewed or an attempt to renew them ended. A request notes it to
    /// find out later whether that happened since.
    generation: AtomicU64,
    /// Held while refused headers are renewed. Not the lock of `state`, so
    /// that other requests go on meanwhile.
    renewing: tokio::sync::Mutex<()>,
    /// Mirror of `HttpState::session_id` readable without the async lock,
    /// for the reply header.
    public_session: Mutex<Option<String>>,
    /// Next id for a request sent downstream. Every client of the route
    /// shares one downstream session, and MCP forbids reusing a request id
    /// within a session, so the gateway assigns its own ids (as for stdio).
    next_id: AtomicU64,
    /// See [`InflightIds`].
    inflight: InflightIds,
    /// Set at shutdown: in-flight exchanges are abandoned (they fail with
    /// "closed", as requests to a killed stdio server do).
    closing: watch::Sender<bool>,
}

/// How long shutdown waits for a route's state, which an abandoned handshake
/// releases as soon as its task runs.
const SHUTDOWN_LOCK_WAIT: Duration = Duration::from_secs(1);

#[derive(Default)]
struct HttpState {
    /// The route's target, with the headers of the headers helper when there
    /// is one. Set with the session and kept until the server refuses them.
    target: Option<Arc<HttpTarget>>,
    /// `initialize` result of the live session.
    init_result: Option<Value>,
    session_id: Option<String>,
    /// Negotiated `protocolVersion`, sent as `MCP-Protocol-Version`.
    protocol: Option<String>,
    /// Why the last attempt to open a session or to renew its headers
    /// failed. It is also the answer to the requests that waited for it.
    failure: Option<DsError>,
}

/// The session one request is sent in.
struct HttpSession {
    target: Arc<HttpTarget>,
    id: Option<String>,
    protocol: Option<String>,
    /// [`HttpRoute::generation`] when it was read.
    generation: u64,
}

impl HttpRoute {
    /// A fresh downstream request id.
    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The live session in `st`, which is this route's state.
    fn session(&self, st: &HttpState) -> Option<HttpSession> {
        st.init_result.as_ref()?;
        Some(HttpSession {
            target: st.target.clone()?,
            id: st.session_id.clone(),
            protocol: st.protocol.clone(),
            generation: self.generation(),
        })
    }

    /// Replace `st`, which is this route's state.
    fn replace(&self, st: &mut HttpState, new: HttpState) {
        *self.public_session.lock() = new.session_id.clone();
        *st = new;
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Run `fut` unless the route is (or starts) shutting down; `None` when
    /// it was abandoned.
    async fn unless_closing<T>(&self, fut: impl std::future::Future<Output = T>) -> Option<T> {
        let mut closing = self.closing.subscribe();
        if *closing.borrow_and_update() {
            return None;
        }
        tokio::select! {
            v = fut => Some(v),
            // (The `Ref` returned by `wait_for` is not `Send`, so drop it
            // inside the inner future.)
            () = async { let _ = closing.wait_for(|c| *c).await; } => None,
        }
    }

    fn new(spec: &McpServerSpec) -> Option<Self> {
        let target = match spec {
            McpServerSpec::Stdio { .. } => return None,
            McpServerSpec::Http { url, headers } => HttpTarget::new(url, headers)
                .map(Arc::new)
                .map_err(refusal_reason),
            McpServerSpec::LegacySse { .. } => Err(LEGACY_SSE_REFUSAL.to_string()),
        };
        Some(Self {
            target,
            state: tokio::sync::Mutex::new(HttpState::default()),
            generation: AtomicU64::new(0),
            renewing: tokio::sync::Mutex::new(()),
            public_session: Mutex::new(None),
            next_id: AtomicU64::new(1),
            inflight: InflightIds::default(),
            closing: watch::channel(false).0,
        })
    }
}

fn http_err(e: HttpError) -> DsError {
    match e {
        HttpError::Refused(m) => DsError::Unsupported(m),
        HttpError::Failed(m) => DsError::Http(m),
        HttpError::Denied(status) => DsError::Http(format!("HTTP status {status}")),
        HttpError::SessionExpired => DsError::Http(
            "the server no longer knows this session (404); the next request starts a new one"
                .into(),
        ),
        HttpError::Timeout => DsError::Timeout,
        HttpError::TooLarge(n) => DsError::Oversize(n),
        HttpError::Closed => DsError::Http("the event stream ended without a response".into()),
    }
}

impl Downstream {
    /// How long the server gets to answer `initialize` (which for a stdio
    /// server includes starting it).
    fn startup_timeout(&self) -> Duration {
        self.settings
            .startup_timeout
            .map_or(self.timeout, |t| t.max(self.timeout))
    }

    /// How long one request may take.
    fn request_timeout(&self, msg: &Value) -> Duration {
        let is_call = msg.get("method").and_then(Value::as_str) == Some("tools/call");
        self.settings
            .call_timeout
            .filter(|_| is_call)
            .unwrap_or(self.timeout)
    }

    /// The `Mcp-Session-Id` to return to clients of an HTTP route.
    fn http_session_id(&self) -> Option<String> {
        self.http.as_ref()?.public_session.lock().clone()
    }

    /// `target` with the headers the server's headers helper prints now, or
    /// `target` itself when there is no helper.
    async fn with_fresh_headers(
        &self,
        target: &Arc<HttpTarget>,
    ) -> Result<Arc<HttpTarget>, DsError> {
        let Some(helper) = &self.settings.headers_helper else {
            return Ok(target.clone());
        };
        let headers = helper.run().await.map_err(DsError::Helper)?;
        Ok(Arc::new(
            target.with_headers(headers, helper.keep_authorization),
        ))
    }

    /// The session to repeat a request in after the server refused the
    /// headers of `refused` (401 or 403): one with other headers, or `None`
    /// when there are none to be had.
    ///
    /// Requests that were refused in the same session share one run of the
    /// helper and its outcome, also when it failed or printed the same again.
    async fn after_denial(
        &self,
        route: &HttpRoute,
        refused: &HttpSession,
    ) -> Result<Option<HttpSession>, DsError> {
        let (Ok(configured), Some(helper)) = (&route.target, &self.settings.headers_helper) else {
            return Ok(None);
        };
        let _renewing = route.renewing.lock().await;
        if route.generation() == refused.generation {
            let renewed = self
                .renew(route, configured, refused, helper.new_session)
                .await;
            let mut st = route.state.lock().await;
            // Otherwise the session was lost meanwhile, and what was opened
            // since then, if anything, has headers as new as these.
            if route.generation() == refused.generation {
                let mut new = std::mem::take(&mut *st);
                new.failure = None;
                match renewed {
                    Ok(Some(renewed)) if renewed.init_result.is_some() => new = renewed,
                    Ok(Some(renewed)) => new.target = renewed.target,
                    Ok(None) => {}
                    Err(e) => new.failure = Some(e),
                }
                route.replace(&mut st, new);
            }
        }
        let st = route.state.lock().await;
        if let Some(e) = &st.failure {
            return Err(e.clone());
        }
        Ok(route
            .session(&st)
            .filter(|now| !now.target.same_headers(&refused.target)))
    }

    /// What replaces the headers of `refused`: `None` when the helper prints
    /// the same again, a state with only a target, or with `new_session` the
    /// state of a session opened with the new headers.
    ///
    /// The refused session is not ended: other requests may still run in it.
    async fn renew(
        &self,
        route: &HttpRoute,
        configured: &Arc<HttpTarget>,
        refused: &HttpSession,
        new_session: bool,
    ) -> Result<Option<HttpState>, DsError> {
        let fresh = self.with_fresh_headers(configured).await?;
        if fresh.same_headers(&refused.target) {
            return Ok(None);
        }
        if new_session {
            let (state, _) = self.http_handshake(route, &fresh, None).await?;
            return Ok(state);
        }
        Ok(Some(HttpState {
            target: Some(fresh),
            ..HttpState::default()
        }))
    }

    /// Handshake with the HTTP server: `initialize` (the client's, or the
    /// gateway's own), then `notifications/initialized`. Returns the state
    /// with the session, `None` when the server refused the client's
    /// `initialize`, and the `initialize` reply when it is the client's.
    async fn http_handshake(
        &self,
        route: &HttpRoute,
        target: &Arc<HttpTarget>,
        client_init: Option<&Value>,
    ) -> Result<(Option<HttpState>, Option<Value>), DsError> {
        let version = self
            .client_version
            .lock()
            .clone()
            .unwrap_or_else(|| DEFAULT_PROTOCOL_VERSION.to_string());
        let mut init = client_init.map(without_unrelayable_capabilities).unwrap_or_else(|| {
            json!({
                "jsonrpc": "2.0", "method": "initialize",
                "params": {
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": {"name": "entangle-gateway", "version": env!("CARGO_PKG_VERSION")}
                }
            })
        });
        init["id"] = json!(route.next_id());
        let reply = target
            .post(&init, None, None, self.startup_timeout(), self.max_message)
            .await
            .map_err(http_err)?;
        let Some(mut resp) = reply.message else {
            return Err(DsError::Http("initialize got no response".into()));
        };
        // The client gets its own id back (unused for the gateway's own).
        resp["id"] = client_init
            .and_then(|m| m.get("id").cloned())
            .unwrap_or(Value::Null);
        let Some(result) = resp.get("result").cloned() else {
            // Refused (e.g. unsupported protocol version): no session.
            if client_init.is_some() {
                return Ok((None, Some(resp)));
            }
            let why = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("no result");
            return Err(DsError::Refused {
                why: why.to_owned(),
                http: true,
            });
        };
        let protocol = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        target
            .post(
                &note,
                reply.session_id.as_deref(),
                protocol.as_deref(),
                self.timeout,
                self.max_message,
            )
            .await
            .map_err(http_err)?;
        let state = HttpState {
            target: Some(target.clone()),
            init_result: Some(result),
            session_id: reply.session_id,
            protocol,
            failure: None,
        };
        Ok((Some(state), client_init.map(|_| resp)))
    }

    async fn http_call(&self, route: &HttpRoute, mut msg: Value) -> Result<Value, DsError> {
        let target = route
            .target
            .as_ref()
            .map_err(|why| DsError::Unsupported(why.clone()))?;
        let is_init = msg.get("method").and_then(Value::as_str) == Some("initialize");
        if is_init {
            if let Some(v) = msg
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
            {
                *self.client_version.lock() = Some(v.to_string());
            }
        }
        let before = route.generation();
        let mut session = {
            let mut st = route.state.lock().await;
            if st.init_result.is_none() {
                // One failed attempt answers every request that waited for it.
                if let Some(e) = st.failure.as_ref().filter(|_| route.generation() != before) {
                    return Err(e.clone());
                }
                // First contact (or after a lost session): handshake while
                // holding the lock so nothing else reaches the server first.
                let opened = async {
                    let target = self.with_fresh_headers(target).await?;
                    self.http_handshake(route, &target, is_init.then_some(&msg))
                        .await
                }
                .await;
                match opened {
                    Ok((state, reply)) => {
                        route.replace(&mut st, state.unwrap_or_default());
                        if let Some(reply) = reply {
                            return Ok(reply);
                        }
                    }
                    Err(e) => {
                        let failure = Some(e.clone());
                        route.replace(
                            &mut st,
                            HttpState {
                                failure,
                                ..HttpState::default()
                            },
                        );
                        return Err(e);
                    }
                }
            } else if is_init {
                if let Some(cached) = st.init_result.clone() {
                    return Ok(json!({"jsonrpc": "2.0", "id": msg.get("id"), "result": cached}));
                }
            }
            route.session(&st).ok_or(DsError::Closed)?
        };
        // A gateway-unique id downstream (never the client's, which another
        // client of this session may be using too); the client's id is
        // restored on the reply.
        let client_id = msg.get("id").cloned().unwrap_or(Value::Null);
        let timeout = self.request_timeout(&msg);
        let id = route.next_id();
        msg["id"] = json!(id);
        let _entry = HttpInFlight::new(route, id, &client_id);
        let send = |session: &HttpSession| {
            let (target, id, protocol) = (
                session.target.clone(),
                session.id.clone(),
                session.protocol.clone(),
            );
            let (msg, max) = (&msg, self.max_message);
            async move {
                target
                    .post(msg, id.as_deref(), protocol.as_deref(), timeout, max)
                    .await
            }
        };
        let mut result = send(&session).await;
        // A refused request had no effect, so it can be sent again, once.
        if matches!(result, Err(HttpError::Denied(_))) {
            if let Some(renewed) = self.after_denial(route, &session).await? {
                session = renewed;
                result = send(&session).await;
                // The server may accept a session only with the headers that
                // opened it, so the next request opens another one.
                let kept = self.settings.headers_helper.as_ref();
                if matches!(result, Err(HttpError::Denied(_)))
                    && session.id.is_some()
                    && kept.is_some_and(|h| !h.new_session)
                {
                    let mut st = route.state.lock().await;
                    if route.generation() == session.generation {
                        route.replace(&mut st, HttpState::default());
                    }
                }
            }
        }
        match result {
            Ok(r) => {
                let mut resp = r
                    .message
                    .ok_or_else(|| DsError::Http("the server sent no response".into()))?;
                resp["id"] = client_id;
                Ok(resp)
            }
            Err(HttpError::SessionExpired) => {
                let mut st = route.state.lock().await;
                // Only if nobody has re-established a session meanwhile.
                if st.session_id == session.id {
                    route.replace(&mut st, HttpState::default());
                }
                Err(http_err(HttpError::SessionExpired))
            }
            Err(HttpError::Timeout) => {
                // MCP Streamable HTTP: a dropped connection is not a
                // cancellation, so say so explicitly (best effort, briefly
                // bounded), as for stdio. The request may not even have
                // reached the server; a cancellation for an unknown id is
                // ignored there.
                let cancel = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": id, "reason": "timed out in the Entanglement gateway"}
                });
                let _ = session
                    .target
                    .post(
                        &cancel,
                        session.id.as_deref(),
                        session.protocol.as_deref(),
                        CANCEL_WRITE_TIMEOUT.min(self.timeout),
                        self.max_message,
                    )
                    .await;
                Err(DsError::Timeout)
            }
            Err(e) => Err(http_err(e)),
        }
    }

    async fn http_notify(&self, route: &HttpRoute, msg: &Value) {
        let method = msg.get("method").and_then(Value::as_str);
        let session = route.session(&*route.state.lock().await);
        let Some(session) = session else {
            tracing::debug!(server = %self.name, "notification dropped: downstream not initialized");
            return;
        };
        // The gateway sent its own `notifications/initialized`.
        if method == Some("notifications/initialized") {
            return;
        }
        // Request ids are remapped, so a cancellation must name the
        // downstream id; forwarding the client's id could cancel another
        // client's request.
        let remapped;
        let msg = if method == Some("notifications/cancelled") {
            let Some(m) = remap_cancellation(&route.inflight, msg) else {
                tracing::debug!(server = %self.name, "cancellation for no single in-flight request dropped");
                return;
            };
            remapped = m;
            &remapped
        } else {
            msg
        };
        if let Err(e) = session
            .target
            .post(
                msg,
                session.id.as_deref(),
                session.protocol.as_deref(),
                self.timeout,
                self.max_message,
            )
            .await
        {
            tracing::debug!(server = %self.name, error = ?e, "notification post failed");
        }
    }

    async fn http_shutdown(&self, route: &HttpRoute) {
        // Abandon in-flight exchanges first: a handshake holds the state lock
        // for up to two request timeouts, and every request task holds an
        // in-flight permit that `GatewayHandle::shutdown` waits for.
        route.closing.send_replace(true);
        // The abandoned handshake releases the lock as soon as its task runs;
        // the bound only guards against that not happening.
        let st = match tokio::time::timeout(SHUTDOWN_LOCK_WAIT, route.state.lock()).await {
            Ok(mut st) => std::mem::take(&mut *st),
            Err(_) => HttpState::default(),
        };
        *route.public_session.lock() = None;
        if let (Some(id), Some(target)) = (st.session_id, st.target) {
            target
                .terminate(&id, st.protocol.as_deref(), Duration::from_secs(2))
                .await;
        }
    }
}

impl Downstream {
    /// Return the running process, or start one and complete the MCP
    /// handshake (`initialize`, reply, `notifications/initialized`) while
    /// holding the process lock, so no other request can reach a process
    /// that is not initialized yet and a second `initialize` cannot slip
    /// through to it.
    ///
    /// `client_init` is the client's own `initialize` when that is what
    /// triggers the start: it is used for the handshake and its reply is
    /// returned as the second element. Otherwise the gateway handshakes
    /// itself.
    async fn ensure(
        &self,
        client_init: Option<&Value>,
    ) -> Result<(Arc<StdioProc>, Option<Value>), DsError> {
        let McpServerSpec::Stdio { command, args, env } = &self.spec else {
            // HTTP routes never get here (`call` branches first).
            return Err(DsError::Closed);
        };
        let mut guard = self.proc.lock().await;
        if let Some(p) = &*guard {
            if p.alive.load(Ordering::Acquire) {
                return Ok((p.clone(), None));
            }
        }
        // They come from files of the project, and a terminal shows this line.
        let (server, command_shown) = (printable(&self.name), printable(command));
        tracing::info!(%server, command = %command_shown, "starting downstream MCP server");
        let p = {
            // One lock for the check and the start: shutdown either sees the
            // new process or prevents it.
            let mut started = self.started.lock();
            if started.closing {
                return Err(DsError::Closed);
            }
            let p = StdioProc::spawn(
                &self.name,
                command,
                args,
                env,
                self.settings.cwd.as_deref(),
                self.timeout,
                self.max_message,
            )?;
            started.proc = Arc::downgrade(&p);
            p
        };
        let version = self
            .client_version
            .lock()
            .clone()
            .unwrap_or_else(|| DEFAULT_PROTOCOL_VERSION.to_string());
        let init = client_init.map(without_unrelayable_capabilities).unwrap_or_else(|| {
            // The client skipped (or already completed, against a previous
            // process) the handshake: do it ourselves.
            json!({
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": {"name": "entangle-gateway", "version": env!("CARGO_PKG_VERSION")}
                }
            })
        });
        let resp = match p.request(init, self.startup_timeout()).await {
            Ok(r) => r,
            Err(e) => {
                p.kill().await;
                return Err(e);
            }
        };
        let Some(result) = resp.get("result").cloned() else {
            // Handshake refused (e.g. unsupported protocol version): do not
            // keep a process that was never initialized.
            p.kill().await;
            if client_init.is_some() {
                return Ok((p, Some(resp)));
            }
            let why = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("no result");
            return Err(DsError::Refused {
                why: why.to_owned(),
                http: false,
            });
        };
        *p.init_result.lock() = Some(result);
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        if let Err(e) = p.write_line_within(&note, self.timeout).await {
            p.kill().await;
            return Err(e);
        }
        // The client's own notifications/initialized is dropped as a duplicate.
        p.initialized_sent.store(true, Ordering::Release);
        *guard = Some(p.clone());
        Ok((p, client_init.map(|_| resp)))
    }

    /// One request to a built-in server: the same per-request timeout and
    /// reply-size cap as a proxied one.
    async fn builtin_call(
        &self,
        server: &Arc<dyn crate::builtin::BuiltinServer>,
        msg: Value,
    ) -> Result<Value, DsError> {
        let reply = tokio::time::timeout(self.timeout, server.handle(msg, self.timeout))
            .await
            .map_err(|_| DsError::Timeout)?;
        let size = serde_json::to_vec(&reply).map_or(usize::MAX, |b| b.len());
        if size > self.max_message {
            return Err(DsError::Oversize(self.max_message));
        }
        Ok(reply)
    }

    async fn call(&self, msg: Value) -> Result<Value, DsError> {
        if let Some(server) = &self.builtin {
            return self.builtin_call(server, msg).await;
        }
        if let Some(route) = &self.http {
            return route
                .unless_closing(self.http_call(route, msg))
                .await
                .unwrap_or(Err(DsError::Closed));
        }
        let is_init = msg.get("method").and_then(Value::as_str) == Some("initialize");
        if is_init {
            if let Some(v) = msg
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
            {
                *self.client_version.lock() = Some(v.to_string());
            }
        }
        let (p, init_reply) = self.ensure(is_init.then_some(&msg)).await?;
        if let Some(reply) = init_reply {
            return Ok(reply);
        }
        if is_init {
            // `ensure` only keeps a process whose handshake succeeded, so
            // the result is always cached.
            if let Some(cached) = p.init_result.lock().clone() {
                return Ok(json!({"jsonrpc": "2.0", "id": msg.get("id"), "result": cached}));
            }
        }
        let timeout = self.request_timeout(&msg);
        p.request(msg, timeout).await
    }

    async fn notify(&self, msg: &Value) {
        if self.builtin.is_some() {
            // Built-in servers keep no session state: nothing to notify.
            return;
        }
        if let Some(route) = &self.http {
            route.unless_closing(self.http_notify(route, msg)).await;
            return;
        }
        let p = {
            let guard = self.proc.lock().await;
            match &*guard {
                Some(p) if p.alive.load(Ordering::Acquire) => p.clone(),
                _ => {
                    tracing::debug!(server = %self.name, "notification dropped: downstream not running");
                    return;
                }
            }
        };
        let method = msg.get("method").and_then(Value::as_str);
        if method == Some("notifications/initialized")
            && p.initialized_sent.swap(true, Ordering::AcqRel)
        {
            return;
        }
        // Request ids are remapped, so a cancellation must name the
        // downstream id; forwarding the client's id could cancel an
        // unrelated request.
        let remapped;
        let msg = if method == Some("notifications/cancelled") {
            let Some(m) = p.remap_cancellation(msg) else {
                tracing::debug!(server = %self.name, "cancellation for no single in-flight request dropped");
                return;
            };
            remapped = m;
            &remapped
        } else {
            msg
        };
        if let Err(e) = p.write_line_within(msg, self.timeout).await {
            tracing::debug!(server = %self.name, error = ?e, "notification write failed");
        }
    }

    async fn shutdown(&self) {
        if self.builtin.is_some() {
            return;
        }
        if let Some(route) = &self.http {
            self.http_shutdown(route).await;
            return;
        }
        // A handshake holds the process lock until the server has answered,
        // so the process is killed first, whoever holds the lock.
        let running = {
            let mut started = self.started.lock();
            started.closing = true;
            started.proc.upgrade()
        };
        if let Some(p) = running {
            p.kill().await;
        }
        if let Ok(mut p) = tokio::time::timeout(SHUTDOWN_LOCK_WAIT, self.proc.lock()).await {
            *p = None;
        }
    }
}

// ---------------------------------------------------------------------------
// Shared state + request handling
// ---------------------------------------------------------------------------

struct Shared {
    token: Vec<u8>,
    servers: BTreeMap<String, Arc<Downstream>>,
    hooks: Arc<dyn GatewayHooks>,
    audit: Mutex<VecDeque<AuditRecord>>,
    sink: Option<Arc<dyn AuditSink>>,
    seq: AtomicU64,
    permits: Arc<Semaphore>,
    /// Total number of permits in `permits`.
    max_in_flight: u32,
    max_body: usize,
    durable_config_hint: Option<String>,
}

impl Shared {
    /// The `ENTANGLE-E0668` text for a request naming a server that is not
    /// in the session config.
    fn unknown_server(&self, seg: &str) -> String {
        // The name comes from the request path: clipped and debug-quoted.
        let name = crate::adapters::decode_server_name(seg).unwrap_or_else(|| seg.to_owned());
        let name = clip(name, 64);
        match &self.durable_config_hint {
            Some(hint) => format!(
                "unknown MCP server {name:?}: it is not in this session's config, and a server \
                 added to the session's temporary config is not routed. Add it to {hint} and \
                 start a new session with `entangle agent run`"
            ),
            None => format!("unknown MCP server {name:?}"),
        }
    }

    /// Audit a refused request and build the answer for it.
    fn refuse(
        &self,
        server: Option<&str>,
        status: StatusCode,
        code: &'static str,
        reason: &str,
    ) -> Response<Full<Bytes>> {
        self.record_refused(server, status, code, reason);
        http_error(status, code, reason)
    }

    fn record_refused(
        &self,
        server: Option<&str>,
        status: StatusCode,
        code: &'static str,
        reason: &str,
    ) {
        let request = RefusedRequest {
            server: server.map(|s| clip(s.to_owned(), AUDIT_TOOL_CAP)),
            status: status.as_u16(),
            code,
            reason: clip(reason.to_owned(), AUDIT_TEXT_CAP),
        };
        tracing::info!(
            target: "entangle::audit",
            server = request.server.as_deref(),
            status = request.status,
            code,
            reason = %request.reason,
            "request refused"
        );
        if let Some(sink) = &self.sink {
            sink.refused(&request);
        }
    }

    fn record(&self, mut rec: AuditRecord, arguments: &Value, reply: Option<&Value>) {
        // Bounded: AUDIT_CAPACITY records of bounded size.
        rec.tool = clip(rec.tool, AUDIT_TOOL_CAP);
        rec.outcome = match rec.outcome {
            AuditOutcome::RpcError { code, message } => AuditOutcome::RpcError {
                code,
                message: clip(message, AUDIT_TEXT_CAP),
            },
            AuditOutcome::Denied { reason } => AuditOutcome::Denied {
                reason: clip(reason, AUDIT_TEXT_CAP),
            },
            AuditOutcome::TransportError { message } => AuditOutcome::TransportError {
                message: clip(message, AUDIT_TEXT_CAP),
            },
            o @ (AuditOutcome::Ok | AuditOutcome::ToolError) => o,
        };
        rec.seq = self.seq.fetch_add(1, Ordering::Relaxed);
        rec.timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        tracing::info!(
            target: "entangle::audit",
            seq = rec.seq,
            server = %rec.server,
            tool = %rec.tool,
            decision = ?rec.decision,
            duration_ms = rec.duration_ms,
            outcome = ?rec.outcome,
            "tools/call"
        );
        if let Some(sink) = &self.sink {
            sink.tool_call(&rec, arguments, reply);
        }
        let mut log = self.audit.lock();
        if log.len() >= AUDIT_CAPACITY {
            log.pop_front();
        }
        log.push_back(rec);
    }
}

/// Length of `v` as JSON text, without building the text.
fn json_len(v: &Value) -> u64 {
    struct Count(u64);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut n = Count(0);
    let _ = serde_json::to_writer(&mut n, v);
    n.0
}

/// Constant-time byte comparison (length is folded into the result rather
/// than short-circuiting).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn json_response(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let mut r = Response::new(Full::new(Bytes::from(bytes)));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

fn http_error(status: StatusCode, code: &str, msg: &str) -> Response<Full<Bytes>> {
    json_response(
        status,
        &rpc_error(Value::Null, -32000, format!("{code}: {msg}")),
    )
}

fn accepted() -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = StatusCode::ACCEPTED;
    r
}

fn authorized(sh: &Shared, req: &Request<Incoming>) -> bool {
    let Some(h) = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some((scheme, tok)) = h.split_once(' ') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("bearer") && ct_eq(tok.trim().as_bytes(), &sh.token)
}

async fn handle(
    sh: Arc<Shared>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(handle_inner(sh, req).await)
}

/// The server name in a request path segment, for the audit.
fn server_name(seg: &str) -> String {
    let seg = seg.trim_end_matches('/');
    crate::adapters::decode_server_name(seg).unwrap_or_else(|| seg.to_owned())
}

async fn handle_inner(sh: Arc<Shared>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    if !authorized(&sh, &req) {
        let server = req.uri().path().strip_prefix("/mcp/").map(server_name);
        let mut r = sh.refuse(
            server.as_deref(),
            StatusCode::UNAUTHORIZED,
            "ENTANGLE-E0670",
            "missing or invalid bearer token",
        );
        r.headers_mut()
            .insert("www-authenticate", HeaderValue::from_static("Bearer"));
        return r;
    }
    let Some(seg) = req.uri().path().strip_prefix("/mcp/") else {
        return sh.refuse(
            None,
            StatusCode::NOT_FOUND,
            "ENTANGLE-E0668",
            "no such route",
        );
    };
    let seg = seg.trim_end_matches('/');
    let ds = crate::adapters::decode_server_name(seg)
        .and_then(|n| sh.servers.get(&n).cloned().map(|d| (n, d)));
    let Some((name, ds)) = ds else {
        return sh.refuse(
            Some(&server_name(seg)),
            StatusCode::NOT_FOUND,
            "ENTANGLE-E0668",
            &sh.unknown_server(seg),
        );
    };
    if req.method() != Method::POST {
        let mut r = sh.refuse(
            Some(&name),
            StatusCode::METHOD_NOT_ALLOWED,
            "ENTANGLE-E0666",
            "only POST is supported",
        );
        r.headers_mut()
            .insert("allow", HeaderValue::from_static("POST"));
        return r;
    }
    let Ok(permit) = sh.permits.clone().try_acquire_owned() else {
        let mut r = sh.refuse(
            Some(&name),
            StatusCode::SERVICE_UNAVAILABLE,
            "ENTANGLE-E0665",
            "too many requests in flight",
        );
        r.headers_mut()
            .insert("retry-after", HeaderValue::from_static("1"));
        return r;
    };

    let body = match Limited::new(req.into_body(), sh.max_body).collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
            return sh.refuse(
                Some(&name),
                StatusCode::PAYLOAD_TOO_LARGE,
                "ENTANGLE-E0667",
                "request body too large",
            )
        }
        Err(_) => {
            return sh.refuse(
                Some(&name),
                StatusCode::BAD_REQUEST,
                "ENTANGLE-E0666",
                "unreadable body",
            )
        }
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            sh.record_refused(
                Some(&name),
                StatusCode::BAD_REQUEST,
                "ENTANGLE-E0666",
                "the body is not JSON",
            );
            return json_response(
                StatusCode::BAD_REQUEST,
                &rpc_error(
                    Value::Null,
                    -32700,
                    format!("ENTANGLE-E0666: parse error: {e}"),
                ),
            );
        }
    };

    // From here on the request is accepted: process it in its own task,
    // which owns the in-flight permit. If the client disconnects, hyper drops
    // this future, but the task still runs to completion, so a call that
    // reached the downstream always gets after_tool and its audit record,
    // and keeps counting against max_in_flight until it is really done.
    let work = tokio::spawn(async move {
        let _permit = permit;
        process(&sh, &name, &ds, parsed).await
    });
    match work.await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "gateway request task failed");
            json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &rpc_error(Value::Null, -32603, "internal gateway error"),
            )
        }
    }
}

/// Handle one parsed body (single message or batch); an HTTP route's
/// `Mcp-Session-Id` is returned in the reply header.
async fn process(sh: &Shared, name: &str, ds: &Downstream, parsed: Value) -> Response<Full<Bytes>> {
    let mut resp = process_messages(sh, name, ds, parsed).await;
    if let Some(v) = ds
        .http_session_id()
        .and_then(|id| HeaderValue::from_str(&id).ok())
    {
        resp.headers_mut().insert("mcp-session-id", v);
    }
    resp
}

async fn process_messages(
    sh: &Shared,
    name: &str,
    ds: &Downstream,
    parsed: Value,
) -> Response<Full<Bytes>> {
    match parsed {
        Value::Array(items) => {
            if items.is_empty() {
                sh.record_refused(
                    Some(name),
                    StatusCode::BAD_REQUEST,
                    "ENTANGLE-E0666",
                    "empty batch",
                );
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &rpc_error(Value::Null, -32600, "ENTANGLE-E0666: empty batch"),
                );
            }
            let mut replies = Vec::new();
            for m in items {
                if let Some(r) = handle_message(sh, name, ds, m).await {
                    replies.push(r);
                }
            }
            if replies.is_empty() {
                accepted()
            } else {
                json_response(StatusCode::OK, &Value::Array(replies))
            }
        }
        other => match handle_message(sh, name, ds, other).await {
            Some(r) => json_response(StatusCode::OK, &r),
            None => accepted(),
        },
    }
}

fn classify(resp: &Value) -> AuditOutcome {
    if let Some(err) = resp.get("error") {
        return AuditOutcome::RpcError {
            code: err.get("code").and_then(Value::as_i64).unwrap_or(0),
            message: err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        };
    }
    if resp.pointer("/result/isError").and_then(Value::as_bool) == Some(true) {
        return AuditOutcome::ToolError;
    }
    AuditOutcome::Ok
}

/// Shape of one valid JSON-RPC 2.0 message from the client.
enum MessageKind {
    /// `method` + `id`.
    Request { method: String, id: Value },
    /// `method`, no `id`.
    Notification { method: String },
    /// `id` + exactly one of `result` / `error`.
    Response,
}

/// Validate a message object against JSON-RPC 2.0. On failure returns the id
/// to put in the `-32600 Invalid Request` reply (the message's id when it is
/// usable, else `null`) and the reason.
fn message_kind(
    obj: &serde_json::Map<String, Value>,
) -> Result<MessageKind, (Value, &'static str)> {
    let id = match obj.get("id") {
        None => None,
        Some(v @ (Value::String(_) | Value::Number(_) | Value::Null)) => Some(v.clone()),
        Some(_) => return Err((Value::Null, "id must be a string, number or null")),
    };
    let reply_id = id.clone().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err((reply_id, "jsonrpc must be \"2.0\""));
    }
    match obj.get("method") {
        Some(Value::String(method)) => {
            if obj
                .get("params")
                .is_some_and(|p| !p.is_object() && !p.is_array())
            {
                return Err((reply_id, "params must be an object or an array"));
            }
            let method = method.clone();
            Ok(match id {
                Some(id) => MessageKind::Request { method, id },
                None => MessageKind::Notification { method },
            })
        }
        Some(_) => Err((reply_id, "method must be a string")),
        None if id.is_some() && (obj.contains_key("result") != obj.contains_key("error")) => {
            Ok(MessageKind::Response)
        }
        None => Err((
            reply_id,
            "not a request, notification or response (a response needs an id and exactly one of result/error)",
        )),
    }
}

/// Audit reason for a `tools/call` that arrived without an `id`.
const NOTIFICATION_CALL_REASON: &str = "tools/call sent as notification";

/// An id-less message with a `method`. Only `notifications/*` methods are
/// forwarded: anything else would be a request the downstream might act on
/// (JSON-RPC servers process notifications, they just do not reply) without
/// passing policy or audit. A `tools/call` is still shown to `before_tool`
/// and recorded as denied, so the attempt is visible in the audit log.
async fn handle_notification(
    sh: &Shared,
    server: &str,
    ds: &Downstream,
    method: &str,
    msg: &Value,
) {
    if method.starts_with("notifications/") {
        ds.notify(msg).await;
        return;
    }
    if method == "tools/call" {
        let call = ToolCall {
            server: server.to_string(),
            declared_server: ds.settings.declared_name.clone(),
            tool: msg
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            arguments: msg
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(Value::Null),
        };
        // The policy still sees the attempt (hooks may count or alert on
        // it), but the message is dropped whatever it decides.
        let policy = sh.hooks.before_tool(&call);
        // The agent can send any number of these; the audit has a limit.
        tracing::debug!(
            server = %call.server,
            tool = %clip(call.tool.clone(), AUDIT_TOOL_CAP),
            policy = ?policy,
            "tools/call without an id dropped"
        );
        sh.record(
            AuditRecord {
                seq: 0,
                timestamp_ms: 0,
                server: call.server,
                tool: call.tool,
                decision: AuditDecision::Deny,
                duration_ms: 0,
                request_bytes: json_len(msg),
                reply_bytes: 0,
                outcome: AuditOutcome::Denied {
                    reason: NOTIFICATION_CALL_REASON.to_string(),
                },
            },
            &call.arguments,
            None,
        );
        return;
    }
    tracing::debug!(server = %server, method = %method, "id-less non-notification dropped");
}

/// Process one JSON-RPC message. `None` means "no reply" (HTTP 202).
async fn handle_message(sh: &Shared, server: &str, ds: &Downstream, msg: Value) -> Option<Value> {
    // Invalid messages are answered with HTTP 200 and a JSON-RPC error.
    let refused =
        |why: &str| sh.record_refused(Some(server), StatusCode::OK, "ENTANGLE-E0666", why);
    let Some(obj) = msg.as_object() else {
        refused("message is not a JSON object");
        return Some(rpc_error(
            Value::Null,
            -32600,
            "ENTANGLE-E0666: message is not a JSON object",
        ));
    };
    let (method, id) = match message_kind(obj) {
        Ok(MessageKind::Request { method, id }) => (method, id),
        Ok(MessageKind::Notification { method }) => {
            handle_notification(sh, server, ds, &method, &msg).await;
            return None;
        }
        // The gateway answers server-initiated requests itself, so a client
        // response has nothing to go to.
        Ok(MessageKind::Response) => return None,
        Err((id, why)) => {
            refused(why);
            return Some(rpc_error(
                id,
                -32600,
                format!("ENTANGLE-E0666: invalid request: {why}"),
            ));
        }
    };

    if method != "tools/call" {
        return Some(match ds.call(msg).await {
            Ok(r) => r,
            Err(e) => {
                let (code, text) = e.rpc(server);
                rpc_error(id, code, text)
            }
        });
    }

    let Some(tool) = msg.pointer("/params/name").and_then(Value::as_str) else {
        refused("tools/call requires params.name");
        return Some(rpc_error(
            id,
            -32602,
            "ENTANGLE-E0666: tools/call requires params.name",
        ));
    };
    let call = ToolCall {
        server: server.to_string(),
        declared_server: ds.settings.declared_name.clone(),
        tool: tool.to_string(),
        arguments: msg
            .pointer("/params/arguments")
            .cloned()
            .unwrap_or(Value::Null),
    };
    let started = Instant::now();
    let elapsed = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let request_bytes = json_len(&msg);
    let mk = |decision, outcome, reply: &Value| AuditRecord {
        seq: 0,
        timestamp_ms: 0,
        server: call.server.clone(),
        tool: call.tool.clone(),
        decision,
        duration_ms: elapsed(),
        request_bytes,
        reply_bytes: json_len(reply),
        outcome,
    };

    let decision = match ds.settings.refusal(&call.tool) {
        Some(why) => Decision::Deny { reason: why.into() },
        None => match sh.hooks.before_tool(&call) {
            Decision::Allow if sh.sink.as_ref().is_some_and(|s| s.full()) => Decision::Deny {
                reason: "the audit file of this session is full; start a new session".into(),
            },
            decision => decision,
        },
    };
    if let Decision::Deny { reason } = decision {
        let text = format!(
            "ENTANGLE-E0661: tool call {}/{} denied by policy: {reason}",
            call.server, call.tool
        );
        let reply = rpc_error(id, -32001, text);
        sh.record(
            mk(AuditDecision::Deny, AuditOutcome::Denied { reason }, &reply),
            &call.arguments,
            Some(&reply),
        );
        return Some(reply);
    }

    let (reply, outcome) = match ds.call(msg).await {
        Ok(resp) => {
            let outcome = classify(&resp);
            (resp, outcome)
        }
        Err(e) => {
            let (code, text) = e.rpc(server);
            let message = e.audit_text(server);
            (
                rpc_error(id, code, text),
                AuditOutcome::TransportError { message },
            )
        }
    };
    sh.hooks.after_tool(&call, &outcome);
    sh.record(
        mk(AuditDecision::Allow, outcome, &reply),
        &call.arguments,
        Some(&reply),
    );
    Some(reply)
}

// ---------------------------------------------------------------------------
// Public gateway API
// ---------------------------------------------------------------------------

/// Handle returned from [`Gateway::start`].
///
/// Carries the bound socket address so the caller can splice it into the
/// agent's MCP config. Dropping the handle signals the server to stop;
/// call [`GatewayHandle::shutdown`] to also wait and terminate downstream
/// processes deterministically.
pub struct GatewayHandle {
    /// The address the gateway is bound to (resolved after `0`-port binding).
    pub addr: SocketAddr,
    shared: Arc<Shared>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for GatewayHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayHandle")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl GatewayHandle {
    /// Base URL for gateway routes: `http://<addr>/mcp`.
    pub fn base_url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }

    /// Snapshot of the in-memory audit log (oldest first, capped at 10 000).
    pub fn audit_log(&self) -> Vec<AuditRecord> {
        self.shared.audit.lock().iter().cloned().collect()
    }

    /// Stop accepting, drop open connections, kill every downstream
    /// process (waiting for it to exit) and abandon the in-flight exchanges
    /// of HTTP routes (ending their sessions with a `DELETE`, bounded to a
    /// few seconds), then wait (up to 5 s) for requests still being
    /// processed to write their audit records.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
        for ds in self.shared.servers.values() {
            ds.shutdown().await;
        }
        // Each in-flight request task holds a permit until it has recorded
        // its outcome; with the downstreams gone they finish promptly.
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            self.shared.permits.acquire_many(self.shared.max_in_flight),
        )
        .await;
    }
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        // Best effort when `shutdown()` was not awaited: the accept loop
        // exits and downstream children are `kill_on_drop`.
        let _ = self.stop.send(true);
    }
}

/// Local MCP gateway.
#[derive(Debug)]
pub struct Gateway {
    config: GatewayConfig,
    servers: BTreeMap<String, McpServerSpec>,
    hooks: Arc<dyn GatewayHooks>,
    /// The policy given to [`Gateway::with_policy`], validated at start.
    policy: Option<Policy>,
    request_timeout: Duration,
    max_body_bytes: usize,
    max_downstream_message: usize,
    header_read_timeout: Duration,
    max_connections: usize,
    /// See [`Gateway::with_durable_config_hint`].
    durable_config_hint: Option<String>,
    /// See [`Gateway::with_audit_sink`].
    audit_sink: Option<Arc<dyn AuditSink>>,
    /// See [`Gateway::with_builtin_server`].
    builtins: BTreeMap<String, Arc<dyn crate::builtin::BuiltinServer>>,
    /// See [`Gateway::with_server_settings`].
    settings: BTreeMap<String, ServerSettings>,
}

impl Gateway {
    /// Construct a new gateway with the given config, no downstream servers,
    /// an allow-all policy, a 60 s downstream timeout and a 4 MiB body cap.
    pub fn new(config: GatewayConfig) -> Self {
        Self {
            config,
            servers: BTreeMap::new(),
            hooks: Arc::new(Policy::default()),
            policy: None,
            request_timeout: Duration::from_secs(60),
            max_body_bytes: 4 * 1024 * 1024,
            max_downstream_message: 64 * 1024 * 1024,
            header_read_timeout: Duration::from_secs(30),
            max_connections: 128,
            durable_config_hint: None,
            audit_sink: None,
            settings: BTreeMap::new(),
            builtins: BTreeMap::new(),
        }
    }

    /// Serve `server` in-process on the route `name` (see
    /// [`crate::builtin`]). The route gets the same authentication, policy
    /// hooks, audit, body cap, timeout and reply cap as a proxied server.
    /// [`Gateway::start`] refuses (`ENTANGLE-E0687`) a name that a
    /// configured downstream server also uses.
    #[must_use]
    pub fn with_builtin_server(
        mut self,
        name: impl Into<String>,
        server: Arc<dyn crate::builtin::BuiltinServer>,
    ) -> Self {
        self.builtins.insert(name.into(), server);
        self
    }

    /// Name the durable config file a user edits to add an MCP server
    /// (e.g. `~/.claude.json`). A request for a server that is not
    /// in the session config is refused with `ENTANGLE-E0668` either way;
    /// with a hint the error says where the durable change belongs (spec
    /// §8.3: a server added to the session's temporary config by hand is
    /// not routed).
    #[must_use]
    pub fn with_durable_config_hint(mut self, hint: impl Into<String>) -> Self {
        self.durable_config_hint = Some(hint.into());
        self
    }

    /// Also hand every audit event to `sink` (e.g. an
    /// [`AuditFile`](crate::audit::AuditFile)), next to the in-memory log.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// Per-server working directory, timeouts and tool restrictions, keyed
    /// by route name. A call to a tool that a server's settings do not allow
    /// is denied like one the [`Policy`] denies.
    #[must_use]
    pub fn with_server_settings(mut self, settings: BTreeMap<String, ServerSettings>) -> Self {
        self.settings = settings;
        self
    }

    /// Set the downstream servers, keyed by route name.
    #[must_use]
    pub fn with_servers(mut self, servers: BTreeMap<String, McpServerSpec>) -> Self {
        self.servers = servers;
        self
    }

    /// Use a [`Policy`] for `before_tool`. [`Gateway::start`] refuses it
    /// if a pattern is invalid (see [`Policy::validate`]).
    #[must_use]
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.hooks = Arc::new(policy.clone());
        self.policy = Some(policy);
        self
    }

    /// Use custom hooks.
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<dyn GatewayHooks>) -> Self {
        self.hooks = hooks;
        self.policy = None;
        self
    }

    /// Per-request timeout towards downstream servers.
    #[must_use]
    pub const fn with_request_timeout(mut self, d: Duration) -> Self {
        self.request_timeout = d;
        self
    }

    /// Maximum accepted request body size in bytes.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, n: usize) -> Self {
        self.max_body_bytes = n;
        self
    }

    /// Largest single message (stdout line) accepted from a downstream
    /// server. A server that writes a longer one is killed (its in-flight
    /// requests fail with `ENTANGLE-E0663`) and restarted on the next
    /// request, so a runaway server cannot grow the gateway's memory.
    /// Default 64 MiB.
    #[must_use]
    pub const fn with_max_downstream_message_bytes(mut self, n: usize) -> Self {
        self.max_downstream_message = n;
        self
    }

    /// How long a connection may take to send a complete request head, and
    /// how long a keep-alive connection may sit idle between requests,
    /// before the gateway closes it. Default 30 s.
    #[must_use]
    pub const fn with_header_read_timeout(mut self, d: Duration) -> Self {
        self.header_read_timeout = d;
        self
    }

    /// Maximum concurrently open client connections (at least 1). Further
    /// connections wait, unaccepted, until one closes. Default 128.
    #[must_use]
    pub const fn with_max_connections(mut self, n: usize) -> Self {
        self.max_connections = n;
        self
    }

    /// Borrow the active config.
    pub const fn config(&self) -> &GatewayConfig {
        &self.config
    }

    /// Bind and start serving. Downstream servers are launched lazily on
    /// their first request.
    pub async fn start(&self) -> Result<GatewayHandle, GatewayError> {
        self.config.validate()?;
        if self.config.bearer_token.is_empty() {
            return Err(GatewayError::EmptyBearerToken);
        }
        if self.config.max_in_flight == 0 {
            return Err(GatewayError::ZeroMaxInFlight);
        }
        if let Some(name) = self.builtins.keys().find(|n| self.servers.contains_key(*n)) {
            return Err(GatewayError::BuiltinNameTaken { name: name.clone() });
        }
        if let Some(policy) = &self.policy {
            policy.validate()?;
            for pat in policy.allow.iter().chain(&policy.deny) {
                let known = pat == "*"
                    || self
                        .servers
                        .keys()
                        .chain(self.builtins.keys())
                        .chain(
                            self.settings
                                .values()
                                .filter_map(|s| s.declared_name.as_ref()),
                        )
                        .any(|n| {
                            pat.strip_prefix(n.as_str())
                                .is_some_and(|r| r.starts_with('/'))
                        });
                if !known {
                    tracing::warn!(pattern = %pat, "policy pattern names no configured MCP server");
                }
            }
        }
        // Bounded so the permit count fits the semaphore and `acquire_many`.
        let max_in_flight = u32::try_from(self.config.max_in_flight)
            .unwrap_or(u32::MAX)
            .min(u32::try_from(Semaphore::MAX_PERMITS).unwrap_or(u32::MAX));
        let bind = self.config.bind;
        let listener = TcpListener::bind(bind)
            .await
            .map_err(|source| GatewayError::Bind { addr: bind, source })?;
        let addr = listener
            .local_addr()
            .map_err(|source| GatewayError::Bind { addr: bind, source })?;

        let servers = self
            .servers
            .iter()
            .map(|(name, spec)| {
                (
                    name.clone(),
                    Arc::new(Downstream {
                        name: name.clone(),
                        spec: spec.clone(),
                        timeout: self.request_timeout,
                        settings: self.settings.get(name).cloned().unwrap_or_default(),
                        proc: tokio::sync::Mutex::new(None),
                        started: Mutex::default(),
                        client_version: Mutex::new(None),
                        max_message: self.max_downstream_message,
                        http: HttpRoute::new(spec),
                        builtin: None,
                    }),
                )
            })
            .chain(self.builtins.iter().map(|(name, server)| {
                // Never started: `call` dispatches to `builtin` first.
                let spec = McpServerSpec::Stdio {
                    command: String::new(),
                    args: Vec::new(),
                    env: BTreeMap::new(),
                };
                (
                    name.clone(),
                    Arc::new(Downstream {
                        name: name.clone(),
                        spec,
                        timeout: self.request_timeout,
                        settings: ServerSettings::default(),
                        proc: tokio::sync::Mutex::new(None),
                        started: Mutex::default(),
                        client_version: Mutex::new(None),
                        max_message: self.max_downstream_message,
                        http: None,
                        builtin: Some(server.clone()),
                    }),
                )
            }))
            .collect();
        let shared = Arc::new(Shared {
            token: self.config.bearer_token.clone().into_bytes(),
            servers,
            hooks: self.hooks.clone(),
            audit: Mutex::new(VecDeque::new()),
            sink: self.audit_sink.clone(),
            seq: AtomicU64::new(0),
            permits: Arc::new(Semaphore::new(max_in_flight as usize)),
            max_in_flight,
            max_body: self.max_body_bytes,
            durable_config_hint: self.durable_config_hint.clone(),
        });

        let (stop, mut stop_rx) = watch::channel(false);
        let sh = shared.clone();
        let header_timeout = self.header_read_timeout;
        // Connections are accepted only while a slot is free; the rest wait
        // in the kernel's backlog, so no number of (unauthenticated) local
        // connections can exhaust the process's file descriptors.
        let slots = Arc::new(Semaphore::new(self.max_connections.max(1)));
        let task = tokio::spawn(async move {
            let mut conns: JoinSet<()> = JoinSet::new();
            loop {
                let slot = tokio::select! {
                    _ = stop_rx.changed() => break,
                    slot = slots.clone().acquire_owned() => match slot {
                        Ok(s) => s,
                        Err(_) => break,
                    },
                    Some(_) = conns.join_next(), if !conns.is_empty() => continue,
                };
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    acc = listener.accept() => match acc {
                        Ok((stream, _)) => {
                            let sh = sh.clone();
                            conns.spawn(async move {
                                let _slot = slot;
                                let svc = service_fn(move |req| handle(sh.clone(), req));
                                // The header-read timeout closes connections
                                // that never send a complete request head,
                                // and idle keep-alive connections (hyper
                                // starts it whenever it waits for a head).
                                let _ = http1::Builder::new()
                                    .timer(TokioTimer::new())
                                    .header_read_timeout(header_timeout)
                                    .serve_connection(TokioIo::new(stream), svc)
                                    .await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "gateway accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    },
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                }
            }
            // Dropping the JoinSet aborts every open connection.
            drop(conns);
        });

        tracing::info!(%addr, servers = shared.servers.len(), "MCP gateway listening");
        Ok(GatewayHandle {
            addr,
            shared,
            stop,
            task: Some(task),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_default_is_loopback_ephemeral() {
        let c = GatewayConfig::default();
        assert!(c.bind.ip().is_loopback(), "default bind must be loopback");
        assert_eq!(c.bind.port(), 0, "default port is 0 (ephemeral)");
        assert!(c.max_in_flight >= 1);
    }

    #[tokio::test]
    async fn start_binds_ephemeral_loopback_and_shuts_down() {
        let gw = Gateway::new(GatewayConfig {
            bearer_token: generate_bearer_token(),
            ..GatewayConfig::default()
        });
        let h = gw.start().await.expect("start");
        assert!(h.addr.ip().is_loopback());
        assert_ne!(h.addr.port(), 0);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn start_rejects_empty_token_and_zero_cap() {
        let err = Gateway::new(GatewayConfig::default())
            .start()
            .await
            .expect_err("empty token must be refused");
        assert!(matches!(err, GatewayError::EmptyBearerToken));
        assert!(err.to_string().contains("ENTANGLE-E0623"));
        let err = Gateway::new(GatewayConfig {
            bearer_token: "t".into(),
            max_in_flight: 0,
            ..GatewayConfig::default()
        })
        .start()
        .await
        .expect_err("zero cap must be refused");
        assert!(matches!(err, GatewayError::ZeroMaxInFlight));
    }

    #[test]
    fn gateway_holds_its_config() {
        let cfg = GatewayConfig {
            bind: "127.0.0.1:8765".parse().unwrap(),
            bearer_token: "abc".into(),
            max_in_flight: 4,
            allow_non_loopback: false,
        };
        let gw = Gateway::new(cfg.clone());
        assert_eq!(gw.config().bind, cfg.bind);
        assert_eq!(gw.config().bearer_token, "abc");
        assert_eq!(gw.config().max_in_flight, 4);
    }

    #[test]
    fn generate_bearer_token_is_64_hex_chars() {
        let t = generate_bearer_token();
        assert_eq!(t.len(), 64, "expected 64 hex chars; got {t:?}");
        assert!(
            t.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
            "token must be lowercase hex; got {t:?}"
        );
    }

    #[test]
    fn generate_bearer_token_is_not_repeating() {
        let a = generate_bearer_token();
        let b = generate_bearer_token();
        assert_ne!(a, b, "bearer tokens must differ across calls");
    }

    #[test]
    fn validate_accepts_loopback() {
        let cfg = GatewayConfig::default();
        cfg.validate().expect("loopback default must validate");
    }

    #[test]
    fn validate_rejects_wildcard_bind_by_default() {
        let cfg = GatewayConfig {
            bind: "0.0.0.0:8080".parse().unwrap(),
            ..GatewayConfig::default()
        };
        let err = cfg
            .validate()
            .expect_err("wildcard bind must be refused unless explicitly allowed");
        assert!(matches!(err, GatewayError::NonLoopbackBindRefused { .. }));
        assert!(err.to_string().contains("ENTANGLE-E0622"));
    }

    #[test]
    fn validate_allows_wildcard_when_opted_in() {
        let cfg = GatewayConfig {
            bind: "0.0.0.0:8080".parse().unwrap(),
            allow_non_loopback: true,
            ..GatewayConfig::default()
        };
        cfg.validate().expect("opt-in must validate");
    }

    #[tokio::test]
    async fn start_refuses_non_loopback_bind() {
        let cfg = GatewayConfig {
            bind: "0.0.0.0:0".parse().unwrap(),
            bearer_token: "t".into(),
            ..GatewayConfig::default()
        };
        let err = Gateway::new(cfg)
            .start()
            .await
            .expect_err("non-loopback must error");
        assert!(matches!(err, GatewayError::NonLoopbackBindRefused { .. }));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropped_request_removes_its_pending_entry() {
        // A downstream that reads everything and never answers.
        let p = StdioProc::spawn(
            "t",
            "sh",
            &["-c".into(), "cat >/dev/null".into()],
            &BTreeMap::new(),
            None,
            Duration::from_secs(5),
            1024,
        )
        .expect("spawn sh");
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        let r = tokio::time::timeout(
            Duration::from_millis(200),
            p.request(msg, Duration::from_secs(30)),
        )
        .await;
        assert!(r.is_err(), "the outer timeout must drop the request first");
        assert!(
            p.pending.lock().is_empty(),
            "a dropped request left its pending entry behind"
        );
        p.kill().await;
    }

    #[test]
    fn clip_respects_char_boundaries_and_notes_the_length() {
        assert_eq!(clip("short".into(), 10), "short");
        let s = "é".repeat(10); // 20 bytes, 2 per char
        let c = clip(s, 5);
        assert!(c.starts_with("éé"), "{c}");
        assert!(!c.starts_with("ééé"), "{c}");
        assert!(c.ends_with("[truncated, 20 bytes]"), "{c}");
    }

    #[test]
    fn policy_matches_server_names_that_contain_slashes() {
        let p = Policy {
            allow: vec![],
            deny: vec!["gh/admin/*".into(), "gh/admin/x/exact".into()],
        };
        assert!(matches!(
            p.evaluate("gh/admin", "delete_repo"),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            p.evaluate("gh/admin/x", "exact"),
            Decision::Deny { .. }
        ));
        assert_eq!(p.evaluate("gh", "delete_repo"), Decision::Allow);
        // Tool names containing '/' still match exactly.
        let p = Policy {
            allow: vec!["fs/dir/read".into()],
            deny: vec![],
        };
        assert_eq!(p.evaluate("fs", "dir/read"), Decision::Allow);
        assert!(matches!(p.evaluate("fs", "read"), Decision::Deny { .. }));
    }

    /// A server that has to be served under another name keeps the rules
    /// written for the name in the configuration.
    #[test]
    fn policy_applies_to_the_declared_name_too() {
        let call = |tool: &str| ToolCall {
            server: "p-project".into(),
            declared_server: Some("p".into()),
            tool: tool.into(),
            arguments: Value::Null,
        };
        let policy = |allow: &[&str], deny: &[&str]| Policy {
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            deny: deny.iter().map(|s| (*s).to_owned()).collect(),
        };
        for deny in ["p/drop", "p/*", "p-project/drop"] {
            let d = policy(&[], &[deny]).before_tool(&call("drop"));
            assert!(matches!(d, Decision::Deny { .. }), "{deny}: {d:?}");
        }
        assert_eq!(
            policy(&["p/read"], &["p/drop"]).before_tool(&call("read")),
            Decision::Allow
        );
        assert!(policy(&["p/read"], &[]).before_tool(&call("drop")) != Decision::Allow);
    }

    #[test]
    fn policy_validate_rejects_patterns_that_can_never_match() {
        for bad in [
            "*/delete_file",
            "fs",
            "fs/",
            "/read",
            "fs/*x",
            "f*/read",
            "",
            "**",
        ] {
            let p = Policy {
                allow: vec![],
                deny: vec![bad.into()],
            };
            let err = p.validate().expect_err(bad);
            assert!(err.to_string().contains("ENTANGLE-E0625"), "{bad}: {err}");
            let p = Policy {
                allow: vec![bad.into()],
                deny: vec![],
            };
            assert!(p.validate().is_err(), "allow {bad}");
        }
        for good in ["*", "fs/*", "fs/read", "gh/admin/*", "fs/dir/read"] {
            Policy {
                allow: vec![good.into()],
                deny: vec![good.into()],
            }
            .validate()
            .expect(good);
        }
    }

    #[tokio::test]
    async fn start_refuses_an_invalid_policy_pattern() {
        let err = Gateway::new(GatewayConfig {
            bearer_token: "t".into(),
            ..GatewayConfig::default()
        })
        .with_policy(Policy {
            allow: vec![],
            deny: vec!["*/delete_file".into()],
        })
        .start()
        .await
        .expect_err("a deny rule that can never match must be refused");
        assert!(matches!(err, GatewayError::InvalidPolicyPattern { .. }));
    }

    #[test]
    fn ct_eq_behaves() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"", b"a"));
    }

    #[test]
    fn policy_matching() {
        let p = Policy {
            allow: vec!["fs/*".into(), "git/status".into()],
            deny: vec!["fs/rm".into()],
        };
        assert_eq!(p.evaluate("fs", "read"), Decision::Allow);
        assert_eq!(p.evaluate("git", "status"), Decision::Allow);
        assert!(matches!(p.evaluate("fs", "rm"), Decision::Deny { .. }));
        assert!(matches!(p.evaluate("git", "push"), Decision::Deny { .. }));
        assert_eq!(Policy::default().evaluate("x", "y"), Decision::Allow);
        let deny_all = Policy {
            allow: vec![],
            deny: vec!["*".into()],
        };
        assert!(matches!(deny_all.evaluate("x", "y"), Decision::Deny { .. }));
    }

    /// Requests that wait while the first session is opened: one failed run
    /// of the headers helper answers all of them, and the next request runs
    /// it again.
    #[cfg(unix)]
    #[tokio::test]
    async fn requests_waiting_for_a_session_share_its_failure() {
        let dir = tempfile::tempdir().unwrap();
        let helper = crate::HeadersHelper {
            command: "echo run >> runs; exit 1".into(),
            direct: false,
            cwd: Some(dir.path().to_str().unwrap().into()),
            environment: crate::HelperEnvironment::Inherited,
            variables: BTreeMap::new(),
            keep_authorization: false,
            new_session: true,
        };
        let settings = ServerSettings {
            headers_helper: Some(helper),
            ..ServerSettings::default()
        };
        let spec = McpServerSpec::Http {
            url: "https://never-contacted.invalid/".into(),
            headers: BTreeMap::new(),
        };
        let gw = Gateway::new(GatewayConfig {
            bearer_token: generate_bearer_token(),
            ..GatewayConfig::default()
        })
        .with_servers(BTreeMap::from([("s".to_owned(), spec)]))
        .with_server_settings(BTreeMap::from([("s".to_owned(), settings)]))
        .start()
        .await
        .unwrap();
        let ds = &gw.shared.servers["s"];
        let call = || ds.call(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
        let runs = || std::fs::read_to_string(dir.path().join("runs")).unwrap();
        // All three start to wait before the first one can end.
        let (a, b, c) = tokio::join!(call(), call(), call());
        for r in [a, b, c] {
            assert!(matches!(r, Err(DsError::Helper(_))), "{r:?}");
        }
        assert_eq!(runs(), "run\n");
        assert!(call().await.is_err());
        assert_eq!(runs(), "run\nrun\n");
        gw.shutdown().await;
    }
}
