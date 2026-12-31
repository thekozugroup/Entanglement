use crate::{envelope, errors::RpcError, limits, methods::*};
use serde::{de::DeserializeOwned, Serialize};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{unix::OwnedReadHalf, UnixStream};

/// Default connect timeout: 2 seconds. Short enough to fail fast in the CLI;
/// long enough to tolerate a daemon that's just started up.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long to wait before the next attempt to connect to a socket whose queue
/// is full.
const QUEUE_FULL_PAUSE: Duration = Duration::from_millis(10);

/// Connect to `socket`. While the queue of connections that the daemon has not
/// accepted yet is full, Linux refuses a non-blocking connect with `EAGAIN`:
/// try again until there is a place. The caller limits the time.
pub async fn connect_when_free(socket: &Path) -> std::io::Result<UnixStream> {
    loop {
        match UnixStream::connect(socket).await {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                tokio::time::sleep(QUEUE_FULL_PAUSE).await;
            }
            done => return done,
        }
    }
}

/// A typed JSON-RPC 2.0 client that connects to the `entangled` daemon over
/// its Unix-domain socket.
///
/// Each method call opens a fresh connection, sends one request, and reads one
/// response. The daemon uses newline-delimited JSON framing.
pub struct Client {
    socket_path: PathBuf,
    next_id: AtomicU64,
    connect_timeout: Duration,
    max_response_bytes: Option<usize>,
}

impl Client {
    /// Create a client targeting the given socket path with the default
    /// 2-second connect timeout.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            next_id: AtomicU64::new(1),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_response_bytes: None,
        }
    }

    /// Refuse (`RpcError::Malformed`) a response line longer than `n`
    /// bytes instead of buffering it: a caller that forwards replies under
    /// a size cap (the agent gateway's built-in server) never holds more
    /// than that in memory. Unlimited by default.
    pub fn with_max_response_bytes(mut self, n: usize) -> Self {
        self.max_response_bytes = Some(n);
        self
    }

    /// Override the connect timeout used for every call.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Currently-configured connect timeout.
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Return the default socket path, `~/.entangle/sock`
    /// ([`entangle_fsutil::state_dir`]). It is empty if the home directory is
    /// not known; every call then fails with the reason.
    pub fn default_socket() -> PathBuf {
        entangle_fsutil::state_dir()
            .map(|dir| dir.join("sock"))
            .unwrap_or_default()
    }

    /// Low-level call: serialise `params`, send over UDS, deserialise result.
    async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R, RpcError> {
        if self.socket_path.as_os_str().is_empty() {
            entangle_fsutil::state_dir()?;
        }
        // An error, such as a directory that this user may not enter, does not
        // say that the socket is missing: connecting reports it.
        if matches!(self.socket_path.try_exists(), Ok(false)) {
            return Err(RpcError::DaemonNotRunning(self.socket_path.clone()));
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let line = serde_json::to_string(&envelope::Request {
            jsonrpc: "2.0",
            id,
            method,
            params,
        })?;
        let limit = limits::max_request_bytes(method);
        if line.len() > limit {
            return Err(RpcError::RequestTooLarge {
                method: method.to_owned(),
                size: line.len(),
                limit,
            });
        }

        let stream =
            tokio::time::timeout(self.connect_timeout, connect_when_free(&self.socket_path))
                .await
                .map_err(|_| RpcError::ConnectTimeout {
                    socket: self.socket_path.clone(),
                    timeout: self.connect_timeout,
                })?
                .map_err(|e| match e.kind() {
                    // A daemon that was killed leaves its socket file behind.
                    // A parent that is a file holds no socket either.
                    ErrorKind::ConnectionRefused
                    | ErrorKind::NotFound
                    | ErrorKind::NotADirectory => {
                        RpcError::DaemonNotRunning(self.socket_path.clone())
                    }
                    kind => {
                        let socket = self.socket_path.display();
                        std::io::Error::new(kind, format!("connecting to {socket}: {e}")).into()
                    }
                })?;
        let (rd, mut wr) = stream.into_split();

        // Authenticate the connection first (see [`crate::auth`]). Without a
        // readable token nothing is sent and the daemon refuses the request.
        let sent = async {
            if let Some(token) = crate::auth::read_token(&self.socket_path) {
                wr.write_all(crate::auth::auth_line(&token).as_bytes())
                    .await?;
                wr.write_all(b"\n").await?;
            }
            wr.write_all(line.as_bytes()).await?;
            wr.write_all(b"\n").await?;
            wr.flush().await
        }
        .await;
        match sent {
            Ok(()) => self.read_response(rd, id).await,
            // The daemon refuses some requests before it has read them to the
            // end (no token, too long) and closes the connection. Its answer
            // is still there to read and says why; the write error does not.
            Err(e) if matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) => {
                match self.read_response::<R>(rd, id).await {
                    Err(refusal @ RpcError::Rpc { .. }) => Err(refusal),
                    _ => Err(e.into()),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Read one response line and decode it as the answer to request `id`.
    async fn read_response<R: DeserializeOwned>(
        &self,
        rd: OwnedReadHalf,
        id: u64,
    ) -> Result<R, RpcError> {
        let resp_line = match self.max_response_bytes {
            None => BufReader::new(rd)
                .lines()
                .next_line()
                .await?
                .ok_or_else(|| RpcError::Malformed("empty response".into()))?,
            Some(cap) => {
                use tokio::io::AsyncReadExt as _;
                let mut buf = Vec::new();
                let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
                BufReader::new(rd.take(limit))
                    .read_until(b'\n', &mut buf)
                    .await?;
                if buf.last() == Some(&b'\n') {
                    buf.pop();
                } else if buf.len() > cap {
                    return Err(RpcError::Malformed(format!(
                        "response larger than {cap} bytes"
                    )));
                }
                if buf.is_empty() {
                    return Err(RpcError::Malformed("empty response".into()));
                }
                String::from_utf8(buf)
                    .map_err(|_| RpcError::Malformed("response is not UTF-8".into()))?
            }
        };

        envelope::decode(&resp_line, id)
    }

    /// `version` — return daemon / runtime / types version strings.
    pub async fn version(&self) -> Result<VersionResult, RpcError> {
        self.call(method::VERSION, serde_json::Value::Null).await
    }

    /// `time` — daemon's view of wall-clock UNIX epoch milliseconds.
    pub async fn time(&self) -> Result<TimeResult, RpcError> {
        self.call(method::TIME, serde_json::Value::Null).await
    }

    /// `plugins/list` — return the ids of currently loaded plugins.
    pub async fn plugins_list(&self) -> Result<PluginsListResult, RpcError> {
        self.call(method::PLUGINS_LIST, serde_json::Value::Null)
            .await
    }

    /// `plugins/load` — ask the daemon to load the plugin at `dir` (a
    /// relative `dir` is resolved against this process's working directory
    /// before it is sent).
    pub async fn plugins_load(&self, dir: impl AsRef<Path>) -> Result<PluginsLoadResult, RpcError> {
        self.plugins_load_with(dir, false, false).await
    }

    /// `plugins/load`, with the hot-reload consent flags: a new version of a
    /// loaded plugin that declares more capabilities (or a higher tier) is
    /// only accepted with `accept_new_capabilities`, a lower version only
    /// with `allow_downgrade`.
    pub async fn plugins_load_with(
        &self,
        dir: impl AsRef<Path>,
        accept_new_capabilities: bool,
        allow_downgrade: bool,
    ) -> Result<PluginsLoadResult, RpcError> {
        // The daemon runs in another working directory: a relative `dir` is
        // this process's, so send it absolute (no file-system access; the
        // daemon reports a directory that does not exist).
        let dir = std::path::absolute(dir.as_ref()).unwrap_or_else(|_| dir.as_ref().to_path_buf());
        let p = PluginsLoadParams {
            dir: dir.to_string_lossy().into_owned(),
            accept_new_capabilities,
            allow_downgrade,
        };
        self.call(method::PLUGINS_LOAD, p).await
    }

    /// `plugins/unload` — unload a plugin by id, with the daemon's default
    /// drain time.
    pub async fn plugins_unload(&self, plugin_id: &str) -> Result<(), RpcError> {
        self.plugins_unload_within(plugin_id, None)
            .await
            .map(|_| ())
    }

    /// `plugins/unload` with a drain time in milliseconds
    /// ([`PluginsUnloadParams::drain_ms`]). `None`: the daemon predates
    /// drain times and does not report what became of the running calls.
    pub async fn plugins_unload_within(
        &self,
        plugin_id: &str,
        drain_ms: Option<u64>,
    ) -> Result<Option<PluginDrain>, RpcError> {
        let p = PluginsUnloadParams {
            plugin_id: plugin_id.into(),
            drain_ms,
        };
        self.call(method::PLUGINS_UNLOAD, p).await
    }

    /// `plugins/invoke` — invoke a plugin with raw bytes input.
    ///
    /// Note: `plugins/invoke` is planned for the daemon side.
    pub async fn plugins_invoke(
        &self,
        plugin_id: &str,
        input: Vec<u8>,
        timeout_ms: u64,
    ) -> Result<PluginsInvokeResult, RpcError> {
        let p = PluginsInvokeParams {
            plugin_id: plugin_id.into(),
            input,
            timeout_ms,
        };
        self.call(method::PLUGINS_INVOKE, p).await
    }

    /// `perms/list` — declared capabilities and their grant state, for one
    /// plugin or every loaded plugin.
    pub async fn perms_list(&self, plugin_id: Option<&str>) -> Result<PermsListResult, RpcError> {
        let p = PermsListParams {
            plugin_id: plugin_id.map(str::to_owned),
        };
        self.call(method::PERMS_LIST, p).await
    }

    /// `perms/revoke` — revoke a loaded plugin's capability by manifest key.
    pub async fn perms_revoke(
        &self,
        plugin_id: &str,
        capability: &str,
    ) -> Result<PermsRevokeResult, RpcError> {
        let p = PermsRevokeParams {
            plugin_id: plugin_id.into(),
            capability: capability.into(),
        };
        self.call(method::PERMS_REVOKE, p).await
    }

    /// `trust/apply-revocations` — have the daemon read its set of revoked
    /// publisher keys again. When this returns no new call to one of their
    /// plugins starts.
    pub async fn trust_apply_revocations(&self) -> Result<TrustApplyRevocationsResult, RpcError> {
        self.call(method::TRUST_APPLY_REVOCATIONS, serde_json::Value::Null)
            .await
    }

    /// `mesh/peers` — list peers seen on the mesh.
    pub async fn mesh_peers(&self) -> Result<MeshPeersResult, RpcError> {
        self.call(method::MESH_PEERS, serde_json::Value::Null).await
    }

    /// `mesh/status` — local mesh state: own peer id, transports, peer counts.
    pub async fn mesh_status(&self) -> Result<MeshStatusResult, RpcError> {
        self.call(method::MESH_STATUS, serde_json::Value::Null)
            .await
    }

    /// `security/plan-max-tier` — what would lowering the ceiling to
    /// `max_tier` unload? Changes nothing.
    pub async fn security_plan_max_tier(&self, max_tier: u8) -> Result<MaxTierPlan, RpcError> {
        self.call(method::SECURITY_PLAN_MAX_TIER, MaxTierParams { max_tier })
            .await
    }

    /// `security/apply-max-tier` — apply a new ceiling at runtime; with
    /// `unload`, plugins above it are unloaded and audited. `confirmed`
    /// restricts the unload to the plugins the operator agreed to (see
    /// [`MaxTierApplyParams::confirmed`]). A daemon whose plan says
    /// [`MaxTierPlan::saves`] also saves the ceiling in `config.toml`.
    pub async fn security_apply_max_tier(
        &self,
        max_tier: u8,
        unload: bool,
        confirmed: Option<Vec<String>>,
        drain_ms: Option<u64>,
    ) -> Result<MaxTierApplied, RpcError> {
        self.call(
            method::SECURITY_APPLY_MAX_TIER,
            MaxTierApplyParams {
                max_tier,
                unload,
                confirmed,
                drain_ms,
            },
        )
        .await
    }

    /// `security/cancel-max-tier` — record a cancelled lowering
    /// (`ENTANGLE-I0216`) and, with `revert`, undo the edit of `config.toml`
    /// that asked for it.
    pub async fn security_cancel_max_tier(
        &self,
        requested: u8,
        revert: bool,
    ) -> Result<MaxTierCancelled, RpcError> {
        self.call(
            method::SECURITY_CANCEL_MAX_TIER,
            MaxTierCancelParams {
                max_tier: requested,
                revert,
            },
        )
        .await
    }

    /// `metrics/export` — the daemon's Prometheus exposition text.
    pub async fn metrics_export(&self) -> Result<MetricsExportResult, RpcError> {
        self.call(method::METRICS_EXPORT, serde_json::Value::Null)
            .await
    }

    /// `diag/mesh` — mesh triage report; with `probe`, also measures a round
    /// trip to each trusted peer (each bounded by `probe_timeout_ms`).
    pub async fn diag_mesh(&self, params: DiagMeshParams) -> Result<DiagMeshResult, RpcError> {
        self.call(method::DIAG_MESH, params).await
    }

    /// `logs/read` — read or long-poll a plugin's or subsystem's log buffer.
    ///
    /// With `after` and `wait_ms` set the call can stay open for up to
    /// `wait_ms` (the daemon caps it at [`crate::methods::LOGS_MAX_WAIT_MS`]),
    /// so the client's own read timeout, if any, must exceed that.
    pub async fn logs_read(&self, params: LogsReadParams) -> Result<LogsReadResult, RpcError> {
        self.call(method::LOGS_READ, params).await
    }

    /// `trace/get` — the spans the daemon recorded for a task or trace id.
    pub async fn trace_get(&self, id: &str) -> Result<TraceGetResult, RpcError> {
        self.call(method::TRACE_GET, TraceGetParams { id: id.to_owned() })
            .await
    }

    /// `compute/dispatch` — dispatch a one-shot task via the scheduler.
    pub async fn compute_dispatch(
        &self,
        params: ComputeDispatchParams,
    ) -> Result<ComputeDispatchResult, RpcError> {
        self.call(method::COMPUTE_DISPATCH, params).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_connect_timeout_is_two_seconds() {
        let c = Client::new("/tmp/nope.sock");
        assert_eq!(c.connect_timeout(), Duration::from_secs(2));
    }

    #[test]
    fn with_connect_timeout_overrides() {
        let c = Client::new("/tmp/nope.sock").with_connect_timeout(Duration::from_millis(50));
        assert_eq!(c.connect_timeout(), Duration::from_millis(50));
    }

    #[tokio::test]
    async fn missing_socket_yields_daemon_not_running() {
        let c = Client::new("/var/empty/no-such-socket-2026.sock");
        let err = c.version().await.expect_err("missing socket must error");
        match err {
            RpcError::DaemonNotRunning(p) => {
                assert!(p.ends_with("no-such-socket-2026.sock"));
            }
            other => panic!("expected DaemonNotRunning, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_socket_that_nobody_listens_on_yields_daemon_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sock");
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        assert!(socket.exists());
        let err = Client::new(&socket).version().await.unwrap_err();
        assert!(matches!(err, RpcError::DaemonNotRunning(p) if p == socket));

        // A listener that does not answer is not a missing daemon.
        std::fs::remove_file(&socket).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || listener.accept().map(drop));
        let err = Client::new(&socket).version().await.unwrap_err();
        assert!(!matches!(err, RpcError::DaemonNotRunning(_)), "{err:?}");
    }

    /// Whether a daemon listens behind a path that cannot be looked up is not
    /// known. A loop of links is such a path for root too, unlike a directory
    /// without permission (tested with `entangle doctor`).
    #[tokio::test]
    async fn a_socket_that_cannot_be_looked_up_is_not_a_missing_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::os::unix::fs::symlink("state", &state).unwrap();
        let err = Client::new(state.join("sock")).version().await.unwrap_err();
        assert!(matches!(err, RpcError::Io(_)), "{err:?}");
        assert!(err.to_string().contains("state/sock"), "{err}");

        // A file in place of the state directory holds no socket.
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let err = Client::new(file.join("sock")).version().await.unwrap_err();
        assert!(matches!(err, RpcError::DaemonNotRunning(_)), "{err:?}");
    }
}
