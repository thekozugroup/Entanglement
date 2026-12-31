//! Unix-domain-socket RPC server.
//!
//! Wire format: newline-delimited JSON-RPC 2.0. One request per line,
//! one response per line. Debug-friendly with `nc -U ~/.entangle/sock`, once
//! the first line carries the token (see Hardening).
//!
//! # Hardening
//!
//! - Request lines are read up to [`MAX_REQUEST_BYTES`], the largest limit of
//!   any method ([`entangle_rpc::limits`]); the first line of a connection,
//!   before it is authenticated, only up to [`MAX_CONTROL_REQUEST_BYTES`].
//!   An over-cap line gets a JSON-RPC error and the connection is closed, so a
//!   client cannot force an unbounded allocation. An over-cap first line gets
//!   the `-32001` error for a missing token, whatever it contains. The smaller
//!   limits of single methods are checked by [`crate::methods::dispatch`] once
//!   the line is read.
//! - At most [`MAX_LARGE_REQUESTS`] lines longer than
//!   [`MAX_CONTROL_REQUEST_BYTES`] are held at once over all connections; the
//!   others wait before the rest of their line is read. A line is freed as
//!   soon as its parameters are decoded, before the method runs. The decoded
//!   input of the tasks that run is not counted here.
//! - The accept loop survives transient `accept()` failures (e.g. `EMFILE`)
//!   with bounded exponential backoff instead of killing the control plane.
//! - At most [`MAX_CONCURRENT_CLIENTS`] connections that presented the token
//!   are served at once, and one that is idle for [`CLIENT_READ_TIMEOUT`], or
//!   whose client reads nothing of its reply for that long, is closed.
//!   Connections that have not presented it do not count towards this number.
//!   They have [`AUTH_TIMEOUT`] to do so, and when more than
//!   [`MAX_UNAUTHENTICATED_CLIENTS`] wait at once the oldest is closed. So a
//!   process without the token cannot hold every place. It can still delay the
//!   operator's commands, or make some fail, while it opens connections without
//!   pause: they share the queue of the socket and the
//!   [`MAX_UNAUTHENTICATED_CLIENTS`] places until they have shown the token.
//! - The socket is bound under a [`DaemonLock`], so a second daemon cannot
//!   take it over; only a socket that nobody listens on is replaced. Its
//!   parent directory is created mode `0700`, the socket itself is forced to
//!   `0600` (the server refuses to run otherwise), and each accepted peer must
//!   present the owner's uid via `SO_PEERCRED`.
//! - At each start a random token is written to a `0600` file next to the
//!   socket (`<socket>.token`, see [`entangle_rpc::auth`]); the first line
//!   of every connection must present it, or the connection gets a
//!   `-32001` error and is closed before any method is dispatched. A
//!   process confined by the agent sandbox can connect to the socket (the
//!   sandbox does not mediate `connect()`) but cannot read the token.

use crate::methods;
use crate::ownership::DaemonLock;
use crate::state::DaemonState;
use anyhow::Context as _;
use entangle_core::fault::OwnedFile;
use entangle_rpc::limits::MAX_CONTROL_REQUEST_BYTES;
use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Take};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, Semaphore, SemaphorePermit};

pub use entangle_rpc::limits::MAX_REQUEST_BYTES;

/// Maximum number of concurrently served clients, which have presented the
/// token. Further ones wait until a permit frees up.
pub const MAX_CONCURRENT_CLIENTS: usize = 128;

/// Maximum number of connections that have not presented the token yet. Of more
/// the oldest is closed: a client sends the token at once, so the oldest is the
/// least likely to be one.
pub const MAX_UNAUTHENTICATED_CLIENTS: usize = 128;

/// How long a connection may take in all until it has presented the token.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// How many request lines longer than [`MAX_CONTROL_REQUEST_BYTES`] the
/// daemon holds at once, over all connections. The next one waits up to
/// [`CLIENT_READ_TIMEOUT`] and is then refused with `ENTANGLE-E0606`.
pub const MAX_LARGE_REQUESTS: usize = 4;

static LARGE_REQUESTS: Semaphore = Semaphore::const_new(MAX_LARGE_REQUESTS);

/// How long an authenticated client may sit idle (or stall mid-request, or leave
/// its reply unread without taking a byte of it) before the connection is
/// closed. Bounds how long a stalled client can hold one of the
/// [`MAX_CONCURRENT_CLIENTS`] permits.
pub const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Consecutive `accept()` failures tolerated before the server gives up.
const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 128;

/// Upper bound on the per-error accept backoff sleep.
const ACCEPT_BACKOFF_CAP: Duration = Duration::from_secs(1);

/// A bound RPC socket, already restricted to its owner: what [`bind`]
/// returns and [`serve_listener`] accepts on.
pub struct BoundSocket {
    listener: UnixListener,
    owner_uid: u32,
    path: PathBuf,
    token: Arc<str>,
    files: [OwnedFile; 2],
}

impl BoundSocket {
    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The user id that owns the socket: the daemon's effective user.
    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    /// The socket and the token file, for removal when the daemon exits.
    pub fn files(&self) -> &[OwnedFile] {
        &self.files
    }
}

/// Own `socket_path`, bind it and accept connections indefinitely, spawning a
/// task per client: [`DaemonLock::for_socket`], [`bind`], [`serve_listener`].
///
/// All RPC handlers receive the full `Arc<DaemonState>` so they can reach
/// the kernel, dispatcher, peer store, and identity without rebuilding them
/// per-call.
///
/// Returns an error if another process uses the socket, if it cannot be bound,
/// if its permissions cannot be restricted to owner-only, or if `accept()` fails
/// `MAX_CONSECUTIVE_ACCEPT_ERRORS` times in a row.
pub async fn serve(socket_path: PathBuf, state: Arc<DaemonState>) -> anyhow::Result<()> {
    let lock = DaemonLock::for_socket(&socket_path).await?;
    let bound = bind(&lock)?;
    serve_listener(bound, state).await
}

/// Write a new token, bind the socket that `lock` stands for and restrict it
/// to mode `0600`. Synchronous, so a daemon can have the socket on disk (and
/// registered for removal on a fault exit) before it starts any task that
/// could fail. Must run inside a Tokio runtime (the listener registers with
/// its reactor).
///
/// The caller keeps `lock` for as long as the socket is served.
pub fn bind(lock: &DaemonLock) -> anyhow::Result<BoundSocket> {
    let socket_path = lock.socket();
    // The token exists before the socket does, so a client that can
    // connect can also find it.
    let (token, token_file) = write_token(socket_path)?;
    let mut created = vec![token_file.clone()];
    let bound = (|| {
        let listener = UnixListener::bind(socket_path)
            .with_context(|| format!("failed to bind {}", socket_path.display()))?;
        let socket_file = OwnedFile::at(socket_path)
            .with_context(|| format!("failed to stat socket {}", socket_path.display()))?;
        created.push(socket_file.clone());
        // Restrict permissions to owner-only (0o600) so only the current user
        // can connect; refuse to serve if that does not stick.
        let owner_uid = restrict_socket(socket_path)?;
        Ok(BoundSocket {
            listener,
            owner_uid,
            path: socket_path.to_path_buf(),
            token: token.into(),
            files: [socket_file, token_file],
        })
    })();
    if bound.is_err() {
        for file in created {
            let _ = file.remove();
        }
    }
    bound
}

/// Write a fresh random connection token to `<socket>.token` (mode `0600`,
/// replacing any earlier one atomically) and return it.
fn write_token(socket_path: &Path) -> anyhow::Result<(String, OwnedFile)> {
    use std::io::Read as _;
    let mut raw = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .context("reading /dev/urandom for the RPC token")?;
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let path = entangle_rpc::auth::token_path(socket_path);
    entangle_fsutil::write_private_atomically(&path, token.as_bytes())
        .and_then(|()| OwnedFile::at(&path))
        .map(|file| (token, file))
        .with_context(|| format!("writing {}", path.display()))
}

/// Constant-time comparison of two tokens.
fn token_matches(given: &str, expected: &str) -> bool {
    let (a, b) = (given.as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether `line` is the authentication line carrying `token`.
fn authenticates(line: &str, token: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    v.get("method").and_then(|m| m.as_str()) == Some(entangle_rpc::auth::AUTH_METHOD)
        && v.pointer("/params/token")
            .and_then(|t| t.as_str())
            .is_some_and(|t| token_matches(t, token))
}

/// Accept connections on a socket from [`bind`] until a fatal accept error.
pub async fn serve_listener(bound: BoundSocket, state: Arc<DaemonState>) -> anyhow::Result<()> {
    let BoundSocket {
        listener,
        owner_uid,
        path: socket_path,
        token,
        files: _,
    } = bound;

    tracing::info!(socket_path = %socket_path.display(), "RPC server listening");

    let clients = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    // One entry per connection without the token, the oldest first. Dropping
    // it closes the connection; it is closed itself once the token was shown.
    let mut strangers: VecDeque<oneshot::Sender<()>> = VecDeque::new();
    let mut consecutive_accept_errors: u32 = 0;

    // Never waits for a client, only for the next connection.
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _addr)) => {
                consecutive_accept_errors = 0;
                stream
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionAborted | ErrorKind::Interrupted
                ) =>
            {
                // Per-connection transient failure; keep accepting.
                continue;
            }
            Err(e) => {
                // Resource exhaustion (EMFILE/ENFILE) surfaces as
                // `ErrorKind::Uncategorized` on stable, so we cannot match it
                // by kind: back off on the catch-all instead of terminating
                // the control plane, and give up only after a long streak.
                consecutive_accept_errors += 1;
                if consecutive_accept_errors >= MAX_CONSECUTIVE_ACCEPT_ERRORS {
                    return Err(e).with_context(|| {
                        format!(
                            "accept failed {consecutive_accept_errors} times in a row; giving up"
                        )
                    });
                }
                let backoff = accept_backoff(consecutive_accept_errors);
                tracing::warn!(
                    error = %e,
                    consecutive = consecutive_accept_errors,
                    backoff_ms = backoff.as_millis() as u64,
                    "accept error; backing off"
                );
                tokio::time::sleep(backoff).await;
                continue;
            }
        };

        // Defense-in-depth on top of the 0600 socket mode: only serve peers
        // running as the socket owner's uid (SO_PEERCRED).
        match stream.peer_cred() {
            Ok(cred) if cred.uid() == owner_uid => {}
            Ok(cred) => {
                tracing::warn!(
                    peer_uid = cred.uid(),
                    owner_uid,
                    "rejecting connection from foreign uid"
                );
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to read peer credentials; rejecting connection");
                continue;
            }
        }

        strangers.retain(|s| !s.is_closed());
        if strangers.len() >= MAX_UNAUTHENTICATED_CLIENTS {
            // Those that have sent the token already get the chance to be read.
            tokio::task::yield_now().await;
            strangers.retain(|s| !s.is_closed());
        }
        while strangers.len() >= MAX_UNAUTHENTICATED_CLIENTS {
            tracing::debug!("too many connections without the token; closing the oldest");
            strangers.pop_front();
        }
        let (stranger, evicted) = oneshot::channel();
        strangers.push_back(stranger);

        let s = state.clone();
        let token = token.clone();
        let clients = clients.clone();
        tokio::spawn(async move {
            let served = serve_client(
                stream,
                s,
                &token,
                &clients,
                evicted,
                AUTH_TIMEOUT,
                CLIENT_READ_TIMEOUT,
            );
            if let Err(e) = served.await {
                tracing::warn!(error = %e, "client task ended with error");
            }
        });
    }
}

/// Force the socket to mode `0600` and verify no group/other bits remain.
/// Returns the socket owner's uid (the daemon's effective uid at bind time),
/// used for the per-connection peer-credential check.
fn restrict_socket(socket_path: &Path) -> anyhow::Result<u32> {
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).with_context(
        || {
            format!(
                "failed to set mode 0600 on socket {}",
                socket_path.display()
            )
        },
    )?;
    let meta = std::fs::metadata(socket_path)
        .with_context(|| format!("failed to stat socket {}", socket_path.display()))?;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "socket {} is group/world accessible (mode {:o}); refusing to serve",
            socket_path.display(),
            mode & 0o777
        );
    }
    Ok(meta.uid())
}

/// Bounded exponential backoff for consecutive accept errors:
/// 10 ms, 20 ms, 40 ms, … capped at [`ACCEPT_BACKOFF_CAP`].
fn accept_backoff(consecutive_errors: u32) -> Duration {
    let shift = consecutive_errors.saturating_sub(1).min(7);
    Duration::from_millis(10u64 << shift).min(ACCEPT_BACKOFF_CAP)
}

/// Read the token, wait for one of the `clients` permits and answer requests.
/// Until the token is there the connection ends when `evicted` resolves or
/// after `auth_timeout`; afterwards when the client neither sends a line nor
/// takes a byte of its reply for `patience`.
async fn serve_client(
    stream: UnixStream,
    state: Arc<DaemonState>,
    token: &str,
    clients: &Semaphore,
    evicted: oneshot::Receiver<()>,
    auth_timeout: Duration,
    patience: Duration,
) -> anyhow::Result<()> {
    let mut conn = Connection::new(stream, patience);
    let known = tokio::select! {
        biased;
        known = tokio::time::timeout(auth_timeout, conn.authenticate(token)) => {
            known.unwrap_or(Ok(false))?
        }
        _ = evicted => false,
    };
    if !known {
        return Ok(());
    }
    // Held for the lifetime of the connection.
    let _permit = clients
        .acquire()
        .await
        .context("the RPC server is shutting down")?;

    while let Some(line) = conn.request().await? {
        if line.text.trim().is_empty() {
            continue;
        }
        let resp = methods::dispatch(line, &state).await;
        conn.send(resp).await?;
    }
    Ok(())
}

/// A request line and, for a long one, its place among the
/// [`MAX_LARGE_REQUESTS`]. Dropping it frees both.
struct RequestLine {
    text: String,
    _large: Option<SemaphorePermit<'static>>,
}

impl AsRef<str> for RequestLine {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

/// The two directions of a client's connection.
struct Connection {
    reader: Take<BufReader<OwnedReadHalf>>,
    writer: OwnedWriteHalf,
    /// How long the client may take for one line, or leave a reply unread
    /// without taking a byte of it.
    patience: Duration,
}

impl Connection {
    fn new(stream: UnixStream, patience: Duration) -> Self {
        let (rd, writer) = stream.into_split();
        Self {
            reader: BufReader::new(rd).take(0),
            writer,
            patience,
        }
    }

    /// Send one reply line. Fails when the client takes no byte for
    /// `patience`: a stopped client would otherwise hold its connection and the
    /// reply for as long as it exists.
    async fn send(&mut self, mut reply: String) -> io::Result<()> {
        reply.push('\n');
        let mut rest = reply.as_bytes();
        while !rest.is_empty() {
            let written = tokio::time::timeout(self.patience, self.writer.write(rest))
                .await
                .map_err(|_| io::Error::new(ErrorKind::TimedOut, "the client does not read"))??;
            if written == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            rest = &rest[written..];
        }
        Ok(())
    }

    /// Append to `buf` up to the end of the line, but at most one byte more
    /// than `cap`: so a line of exactly the cap plus its delimiter (legal)
    /// differs from a longer one ([`is_cut`]), of which nothing more is
    /// buffered. The number of bytes, or `None` when the client took too long.
    async fn read(&mut self, buf: &mut Vec<u8>, cap: usize) -> io::Result<Option<usize>> {
        self.reader.set_limit((cap + 1 - buf.len()) as u64);
        match tokio::time::timeout(self.patience, self.reader.read_until(b'\n', buf)).await {
            Ok(read) => read.map(Some),
            Err(_elapsed) => {
                tracing::debug!("client read timed out; reaping connection");
                Ok(None)
            }
        }
    }

    /// Whether the first line carries `token`. Any other line is answered with
    /// an error. Only the small cap applies here; a longer line cannot carry
    /// the token.
    async fn authenticate(&mut self, token: &str) -> anyhow::Result<bool> {
        let mut line = Vec::new();
        match self.read(&mut line, MAX_CONTROL_REQUEST_BYTES).await? {
            None | Some(0) => return Ok(false),
            Some(_) => {}
        }
        let known = !is_cut(&line, MAX_CONTROL_REQUEST_BYTES)
            && std::str::from_utf8(&line).is_ok_and(|line| authenticates(line, token));
        if !known {
            self.send(format!(
                r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":{},"message":"unauthorized: the first line of a connection must carry the token from <socket>.token"}}}}"#,
                entangle_rpc::auth::UNAUTHORIZED,
            ))
            .await?;
        }
        Ok(known)
    }

    /// The next line. `None` if the connection is to be closed: the client
    /// ended it or took too long, or the line is refused, which is answered
    /// with an error.
    async fn request(&mut self) -> anyhow::Result<Option<RequestLine>> {
        let mut buf = Vec::new();
        let mut large = None;
        // Every line starts with the small cap.
        match self.read(&mut buf, MAX_CONTROL_REQUEST_BYTES).await? {
            None | Some(0) => return Ok(None),
            Some(_) => {}
        }
        if is_cut(&buf, MAX_CONTROL_REQUEST_BYTES) {
            // The permit comes before the rest of the line is read, so what
            // waits here is short.
            match tokio::time::timeout(self.patience, LARGE_REQUESTS.acquire()).await {
                Ok(permit) => large = Some(permit.expect("the semaphore is never closed")),
                Err(_elapsed) => {
                    self.send(methods::error_resp(
                        serde_json::Value::Null,
                        -32000,
                        format!(
                            "ENTANGLE-E0606: {MAX_LARGE_REQUESTS} other requests over \
                             {MAX_CONTROL_REQUEST_BYTES} bytes are being read; try again"
                        ),
                    ))
                    .await?;
                    return Ok(None);
                }
            }
            if self.read(&mut buf, MAX_REQUEST_BYTES).await?.is_none() {
                return Ok(None);
            }
            // This comes before the check below, because the cut can be
            // inside a character.
            if is_cut(&buf, MAX_REQUEST_BYTES) {
                self.send(format!(
                    r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":-32600,"message":"ENTANGLE-E0604: invalid request: request exceeds {MAX_REQUEST_BYTES} bytes","data":{{"code":"ENTANGLE-E0604"}}}}}}"#
                ))
                .await?;
                return Ok(None);
            }
        }
        // The final line before EOF can arrive without a delimiter; it is
        // served too.
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        let text = String::from_utf8(buf).context("request line is not valid UTF-8")?;
        Ok(Some(RequestLine {
            text,
            _large: large,
        }))
    }
}

/// Whether the read of `buf` ended at `cap` and not at the end of the line.
fn is_cut(buf: &[u8], cap: usize) -> bool {
    buf.last() != Some(&b'\n') && buf.len() > cap
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_peers::PeerStore;
    use entangle_runtime::{Kernel, KernelConfig};
    use entangle_scheduler::{Dispatcher, WorkerPool};
    use entangle_signing::{IdentityKeyPair, Keyring};
    use entangle_types::peer_id::PeerId;

    fn make_state() -> Arc<DaemonState> {
        let kernel = Arc::new(
            Kernel::new(KernelConfig::default(), Keyring::new())
                .expect("kernel construction must not fail in tests"),
        );
        let worker_pool = WorkerPool::new();
        let identity = IdentityKeyPair::generate();
        let local_peer_id = PeerId::from_public_key_bytes(identity.public().as_bytes());
        let dispatcher = Arc::new(Dispatcher::new(
            worker_pool.clone(),
            kernel.clone(),
            local_peer_id,
        ));
        Arc::new(DaemonState::new(
            kernel,
            dispatcher,
            worker_pool,
            PeerStore::new(),
            identity,
            "test-node".to_owned(),
        ))
    }

    /// [`serve_client`] on a connection that no other one crowds out, with one
    /// timeout for everything.
    async fn serve_one(
        stream: UnixStream,
        state: Arc<DaemonState>,
        token: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let clients = Semaphore::new(1);
        let (_stranger, evicted) = oneshot::channel();
        serve_client(stream, state, token, &clients, evicted, timeout, timeout).await
    }

    /// The time before the token is a total: bytes that arrive do not extend
    /// it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_cannot_put_off_the_token() {
        let state = make_state();
        let clients = Semaphore::new(1);
        let (_stranger, evicted) = oneshot::channel();
        let (client, server) = UnixStream::pair().unwrap();
        let writer = tokio::spawn(async move {
            // Until the server closes the connection.
            while client.writable().await.is_ok() && client.try_write(b" ").is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let (auth, read) = (Duration::from_millis(200), Duration::from_secs(600));
        let served = serve_client(server, state, "t", &clients, evicted, auth, read);
        tokio::time::timeout(Duration::from_secs(30), served)
            .await
            .expect("the connection outlived the time for the token")
            .unwrap();
        writer.await.unwrap();
    }

    /// N stalled connections (clients that connect but never send a byte)
    /// must all be reaped by the per-read timeout, so they cannot pin
    /// buffers and file descriptors forever.
    #[tokio::test(flavor = "multi_thread")]
    async fn stalled_connections_are_reaped_by_read_timeout() {
        let state = make_state();
        let mut held_clients = Vec::new();
        let mut tasks = Vec::new();

        for _ in 0..8 {
            let (client, server) = UnixStream::pair().expect("socketpair");
            held_clients.push(client); // keep the peer open: a genuine stall
            let s = state.clone();
            tasks.push(tokio::spawn(async move {
                serve_one(server, s, "t", Duration::from_millis(100)).await
            }));
        }

        for task in tasks {
            let result = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("stalled client was not reaped by the read timeout")
                .expect("client task panicked");
            assert!(result.is_ok(), "reaped connection must close cleanly");
        }
        drop(held_clients);
    }

    /// A client that stalls *between* requests is also reaped, after having
    /// been served normally first.
    #[tokio::test(flavor = "multi_thread")]
    async fn active_then_stalled_connection_is_reaped() {
        let state = make_state();
        let (mut client, server) = UnixStream::pair().expect("socketpair");
        let task =
            tokio::spawn(
                async move { serve_one(server, state, "t", Duration::from_millis(200)).await },
            );

        client
            .write_all(format!("{}\n", entangle_rpc::auth::auth_line("t")).as_bytes())
            .await
            .unwrap();
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"version\",\"params\":{}}\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).expect("valid JSON response");
        assert_eq!(v["id"], 1);
        assert!(v["result"]["entangled"].is_string());

        // Now stall: send nothing further. The server must reap us.
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("stalled client was not reaped by the read timeout")
            .expect("client task panicked");
        assert!(result.is_ok());
    }

    /// Review finding 1(b): a connection that does not present the token
    /// gets an error and is closed before any method is dispatched; a wrong
    /// token likewise; the right token is served.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_without_the_token_is_refused_before_dispatch() {
        const VERSION: &[u8] =
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"version\",\"params\":{}}\n";
        for first in [
            None,
            Some(String::new()),
            Some(entangle_rpc::auth::auth_line("wrong-token")),
            Some(entangle_rpc::auth::auth_line("secret-tokeX")),
        ] {
            let state = make_state();
            let (mut client, server) = UnixStream::pair().expect("socketpair");
            let task = tokio::spawn(async move {
                serve_one(server, state, "secret-token", Duration::from_secs(5)).await
            });
            if let Some(line) = &first {
                client
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .unwrap();
            }
            // After a wrong first line the server may already have refused
            // and closed, so this write can fail with EPIPE: that is the
            // behaviour under test, not an error.
            let _ = client.write_all(VERSION).await;
            let mut reader = BufReader::new(client);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).expect("JSON");
            assert_eq!(v["error"]["code"], -32001, "{first:?}: {line}");
            assert!(v.get("result").is_none());
            // The connection is closed: nothing more is read.
            let mut rest = String::new();
            assert_eq!(reader.read_line(&mut rest).await.unwrap(), 0);
            assert!(task.await.unwrap().is_ok());
        }
        // The right token: served.
        let state = make_state();
        let (mut client, server) = UnixStream::pair().expect("socketpair");
        tokio::spawn(async move {
            serve_one(server, state, "secret-token", Duration::from_secs(5)).await
        });
        let auth = format!("{}\n", entangle_rpc::auth::auth_line("secret-token"));
        client.write_all(auth.as_bytes()).await.unwrap();
        client.write_all(VERSION).await.unwrap();
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).expect("JSON");
        assert!(v["result"]["entangled"].is_string(), "{line}");
    }

    /// A first line over the cap is refused whatever it contains: nothing but
    /// blanks, or a character that the cap cuts in two.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_over_cap_first_line_is_refused_whatever_it_contains() {
        for (what, first) in [
            ("ASCII", "x".repeat(MAX_CONTROL_REQUEST_BYTES + 1)),
            ("blank", " ".repeat(MAX_CONTROL_REQUEST_BYTES + 1)),
            ("two-byte", "\u{e9}".repeat(MAX_CONTROL_REQUEST_BYTES)),
        ] {
            let (client, server) = UnixStream::pair().expect("socketpair");
            let state = make_state();
            let task =
                tokio::spawn(
                    async move { serve_one(server, state, "t", CLIENT_READ_TIMEOUT).await },
                );
            let mut client = BufReader::new(client);
            // The daemon may close before it has read the whole line.
            let _ = client.write_all(first.as_bytes()).await;
            let v = reply(&mut client).await;
            assert_eq!(v["error"]["code"], -32001, "{what}: {v}");
            assert!(task.await.unwrap().is_ok(), "{what}");
        }
    }

    async fn reply(reader: &mut BufReader<UnixStream>) -> serde_json::Value {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(20), reader.read_line(&mut line))
            .await
            .expect("no reply")
            .unwrap();
        serde_json::from_str(&line).expect("JSON")
    }

    async fn connected(state: Arc<DaemonState>, patience: Duration) -> BufReader<UnixStream> {
        let (mut client, server) = UnixStream::pair().expect("socketpair");
        tokio::spawn(async move { serve_one(server, state, "t", patience).await });
        let auth = format!("{}\n", entangle_rpc::auth::auth_line("t"));
        client.write_all(auth.as_bytes()).await.unwrap();
        BufReader::new(client)
    }

    const VERSION: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"version\"}\n";

    /// While as many long lines are read as the daemon allows, another one is
    /// refused after a while, a short one is served, and once there is a place
    /// the long one is read.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_long_line_needs_a_place() {
        let mut long = br#"{"jsonrpc":"2.0","id":1,"method":"version","pad":""#.to_vec();
        long.resize(3 * MAX_CONTROL_REQUEST_BYTES, b'x');
        long.extend_from_slice(b"\"}\n");

        let places = LARGE_REQUESTS
            .acquire_many(MAX_LARGE_REQUESTS as u32)
            .await
            .unwrap();
        let state = make_state();
        let mut refused = connected(state.clone(), Duration::from_secs(1)).await;
        // The daemon closes before it has read the whole line.
        let _ = refused.write_all(&long).await;
        let v = reply(&mut refused).await;
        assert_eq!(v["error"]["data"]["code"], "ENTANGLE-E0606", "{v}");

        let mut client = connected(state, CLIENT_READ_TIMEOUT).await;
        client.write_all(VERSION).await.unwrap();
        assert!(reply(&mut client).await["result"].is_object());

        drop(places);
        client.write_all(&long).await.unwrap();
        // It was read to its end: the method's own limit refuses it.
        let v = reply(&mut client).await;
        assert_eq!(v["error"]["data"]["code"], "ENTANGLE-E0604", "{v}");
        assert_eq!(v["id"], 1);
        client.write_all(VERSION).await.unwrap();
        assert!(reply(&mut client).await["result"].is_object());
        assert_eq!(LARGE_REQUESTS.available_permits(), MAX_LARGE_REQUESTS);
    }

    /// A client that never reads (a stopped process) does not hold its
    /// connection.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_that_does_not_read_its_replies_is_dropped() {
        let state = make_state();
        let (mut client, server) = UnixStream::pair().expect("socketpair");
        let task =
            tokio::spawn(
                async move { serve_one(server, state, "t", Duration::from_secs(1)).await },
            );
        let auth = format!("{}\n", entangle_rpc::auth::auth_line("t"));
        client.write_all(auth.as_bytes()).await.unwrap();
        // Each reply repeats the method name, so the replies fill the buffers
        // of the socket; then the daemon stops reading, and later it closes.
        let line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\"}}\n",
            "x".repeat(60_000)
        );
        let sent = tokio::time::timeout(Duration::from_secs(30), async {
            while client.write_all(line.as_bytes()).await.is_ok() {}
        })
        .await;
        assert!(sent.is_ok(), "the connection is still open");
        let error = task.await.unwrap().unwrap_err();
        let kind = error.downcast_ref::<io::Error>().map(io::Error::kind);
        assert_eq!(kind, Some(ErrorKind::TimedOut), "{error}");
    }

    /// The peer's user id is checked on every connection, not only the mode of
    /// the socket.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_from_another_user_is_closed_unanswered() {
        for (other_owner, served) in [(false, true), (true, false)] {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("sock");
            let lock = DaemonLock::for_socket(&socket).await.unwrap();
            let mut bound = bind(&lock).unwrap();
            if other_owner {
                bound.owner_uid = bound.owner_uid.wrapping_add(1);
            }
            let token = bound.token.clone();
            let server = tokio::spawn(serve_listener(bound, make_state()));

            let mut client = UnixStream::connect(&socket).await.unwrap();
            // The daemon may have closed already.
            let auth = format!("{}\n", entangle_rpc::auth::auth_line(&token));
            let _ = client.write_all(auth.as_bytes()).await;
            let _ = client.write_all(VERSION).await;
            let mut line = String::new();
            // Closing with unread input can show as a reset instead of an end.
            let _ = tokio::time::timeout(
                Duration::from_secs(20),
                BufReader::new(client).read_line(&mut line),
            )
            .await
            .expect("neither answered nor closed");
            assert_eq!(line.contains("\"result\""), served, "{line}");
            assert_eq!(line.is_empty(), !served, "{line}");
            server.abort();
        }
    }

    #[tokio::test]
    async fn the_token_file_is_private_and_replaced_at_each_bind() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sock");
        let lock = DaemonLock::for_socket(&sock).await.unwrap();
        let a = bind(&lock).unwrap();
        let path = entangle_rpc::auth::token_path(&sock);
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), &*a.token);
        assert_eq!(a.token.len(), 64);
        let first = a.token.clone();
        drop((a, lock));
        let lock = DaemonLock::for_socket(&sock).await.unwrap();
        let b = bind(&lock).unwrap();
        assert_ne!(first, b.token, "a new token at each start");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), &*b.token);
        for file in b.files() {
            assert!(file.remove().unwrap());
        }
        assert!(!sock.exists() && !path.exists());
    }

    /// The token of a daemon that could not bind is of no use to anybody.
    #[tokio::test]
    async fn a_failed_bind_leaves_no_token() {
        let dir = tempfile::tempdir().unwrap();
        // Longer than the address of a Unix socket can be.
        let sock = dir.path().join("s".repeat(120));
        let lock = DaemonLock::for_socket(&sock).await.unwrap();
        assert!(bind(&lock).is_err());
        assert!(!entangle_rpc::auth::token_path(&sock).exists());
    }

    #[test]
    fn accept_backoff_is_monotonic_and_capped() {
        assert_eq!(accept_backoff(1), Duration::from_millis(10));
        assert_eq!(accept_backoff(2), Duration::from_millis(20));
        assert_eq!(accept_backoff(3), Duration::from_millis(40));
        let mut prev = Duration::ZERO;
        for n in 1..=MAX_CONSECUTIVE_ACCEPT_ERRORS {
            let b = accept_backoff(n);
            assert!(b >= prev, "backoff must not shrink");
            assert!(b <= ACCEPT_BACKOFF_CAP, "backoff must stay capped");
            prev = b;
        }
        assert_eq!(prev, ACCEPT_BACKOFF_CAP);
    }
}
