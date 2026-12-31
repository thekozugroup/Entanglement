//! The proxy task: accepts connections, checks destinations, copies bytes.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use super::http::{self, Asked, Buffered};
use super::scope::{Allowed, Destination, RefusalReason, Refusals};
use super::socks;
use super::{EgressChild, EgressError, EgressMode, EgressOptions, PROXY_USER};

/// Connections of all proxies of native plugins in this process: every client
/// of the daemon can start invocations, and descriptors are limited.
static SHARED_CONNECTIONS: Semaphore = Semaphore::const_new(256);
/// Connections without the password, of all proxies of native plugins in this
/// process, and most that a proxy of its own has.
const MAX_WAITING: usize = 128;
static SHARED_WAITING: LazyLock<Arc<Waiting>> = LazyLock::new(|| Waiting::new(MAX_WAITING));
/// Name lookups of all proxies in this process. A lookup occupies a thread
/// until the C library returns.
static LOOKUPS: Semaphore = Semaphore::const_new(32);
/// Name lookups of one proxy.
const LOOKUPS_PER_PROXY: usize = 4;
/// Names whose addresses are remembered.
const MAX_PINS: usize = 256;
/// Addresses of one name that are tried.
const MAX_ADDRESSES: usize = 8;
/// Buffer per direction of a connection.
const BUFFER: usize = 16 * 1024;
/// The port of the proxy in a network namespace, below the range from which
/// the kernel takes ports for outgoing connections.
#[cfg(target_os = "linux")]
const NAMESPACE_PORT: u16 = 15128;
/// Pause after `accept` failed, for example because descriptors ran out.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// User name and password that clients must give.
pub(super) struct Login {
    password: String,
    /// The value of `Proxy-Authorization` after `Basic `.
    basic: String,
}

impl Login {
    fn new(password: &str) -> Self {
        Self {
            password: password.to_owned(),
            basic: base64::engine::general_purpose::STANDARD
                .encode(format!("{PROXY_USER}:{password}")),
        }
    }

    pub(super) fn accepts(&self, user: &[u8], password: &[u8]) -> bool {
        same(user, PROXY_USER.as_bytes()) & same(password, self.password.as_bytes())
    }

    fn accepts_header(&self, value: Option<&[u8]>) -> bool {
        let Some((scheme, login)) = value.and_then(|v| v.split_at_checked(6)) else {
            return false;
        };
        scheme.eq_ignore_ascii_case(b"basic ") && same(login.trim_ascii(), self.basic.as_bytes())
    }
}

/// Compare without telling by the time taken where the first difference is.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

/// The places of a connection that is served, given back when it ends.
type Places = (OwnedSemaphorePermit, Option<SemaphorePermit<'static>>);

/// Connections to the host's loopback address that have not given the password
/// yet. Every local user can make them, so they take no place of those that
/// have, and when there are too many the oldest one is closed: a client of the
/// child sends the password at once.
struct Waiting {
    limit: usize,
    open: Mutex<WaitingList>,
}

#[derive(Default)]
struct WaitingList {
    next: u64,
    /// By age. Dropping a sender closes the connection.
    connections: BTreeMap<u64, oneshot::Sender<()>>,
}

impl Waiting {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            open: Mutex::default(),
        })
    }

    fn enter(self: &Arc<Self>) -> WaitingPlace {
        let (sender, evicted) = oneshot::channel();
        let mut open = lock(&self.open);
        while open.connections.len() >= self.limit.max(1) {
            open.connections.pop_first();
        }
        let id = open.next;
        open.next += 1;
        open.connections.insert(id, sender);
        WaitingPlace {
            pool: Arc::clone(self),
            id,
            evicted,
        }
    }
}

struct WaitingPlace {
    pool: Arc<Waiting>,
    id: u64,
    /// Ends when the connection has to be closed.
    evicted: oneshot::Receiver<()>,
}

impl Drop for WaitingPlace {
    fn drop(&mut self) {
        lock(&self.pool.open).connections.remove(&self.id);
    }
}

/// What an accepted connection occupies.
enum Admission {
    /// Only the child can connect to this proxy.
    Placed(Places),
    /// Until it has given the password.
    Waiting(WaitingPlace),
}

struct Pin {
    addresses: Vec<IpAddr>,
    until: Option<Instant>,
}

struct Shared {
    options: EgressOptions,
    login: Option<Login>,
    waiting: Arc<Waiting>,
    connections: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
    pins: Mutex<HashMap<String, Pin>>,
    refusals: Mutex<Refusals>,
}

/// These locks guard plain data that is never left half-written.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running proxy. Dropping it closes the listener and every connection.
pub struct EgressProxy {
    task: JoinHandle<()>,
    shared: Arc<Shared>,
}

impl EgressProxy {
    /// What was refused so far.
    pub fn refusals(&self) -> Refusals {
        lock(&self.shared.refusals).clone()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

impl std::fmt::Debug for EgressProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressProxy")
            .field("label", &self.shared.options.label)
            .finish_non_exhaustive()
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.task.abort();
        let logged = self.shared.options.limits.logged_refusals;
        let refusals = lock(&self.shared.refusals);
        if logged > 0 && refusals.total > logged as u64 {
            tracing::warn!(
                target: "entangle::egress",
                plugin = %self.shared.options.label,
                total = refusals.total,
                "network connections refused in this invocation (ENTANGLE-E0676)"
            );
        }
    }
}

fn setup(what: &str) -> impl FnOnce(std::io::Error) -> EgressError + '_ {
    move |e| EgressError::Setup(format!("{what}: {e}"))
}

pub(super) fn start(
    options: EgressOptions,
    mode: EgressMode,
) -> Result<(EgressProxy, EgressChild), EgressError> {
    let runtime = tokio::runtime::Handle::try_current()
        .map_err(|_| EgressError::Setup("no tokio runtime is running".into()))?;
    let gateway_port = options.gateway_port;
    let shared = |login| {
        Arc::new(Shared {
            login,
            waiting: if options.limits.shared {
                Arc::clone(&SHARED_WAITING)
            } else {
                Waiting::new(options.limits.connections.min(MAX_WAITING))
            },
            connections: Arc::new(Semaphore::new(options.limits.connections)),
            lookups: Arc::new(Semaphore::new(LOOKUPS_PER_PROXY)),
            pins: Mutex::default(),
            refusals: Mutex::default(),
            options,
        })
    };
    match mode {
        #[cfg(target_os = "linux")]
        EgressMode::Namespace => {
            let (parent, child) =
                crate::linux::listener::channel().map_err(setup("cannot make a socket pair"))?;
            // The type is only used to wait for the message.
            let parent = tokio::net::UnixStream::from_std(parent.into())
                .map_err(setup("cannot wait for the child"))?;
            // The gateway keeps its port, which is in the configuration the
            // agent reads.
            let proxy_port = if gateway_port == Some(NAMESPACE_PORT) {
                NAMESPACE_PORT + 1
            } else {
                NAMESPACE_PORT
            };
            let ports: Vec<u16> = std::iter::once(proxy_port).chain(gateway_port).collect();
            let shared = shared(None);
            let task = runtime.spawn(accept_in_namespace(
                Arc::clone(&shared),
                parent,
                gateway_port,
            ));
            Ok((
                EgressProxy { task, shared },
                EgressChild {
                    mode,
                    proxy_port,
                    gateway_port,
                    password: None,
                    listeners: Some(crate::linux::listener::Listeners::new(child, &ports)),
                },
            ))
        }
        #[cfg(not(target_os = "linux"))]
        EgressMode::Namespace => Err(EgressError::Setup(
            "network namespaces are not supported on this platform".into(),
        )),
        EgressMode::HostLoopback => {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .and_then(|l| {
                    l.set_nonblocking(true)?;
                    TcpListener::from_std(l)
                })
                .map_err(setup("cannot listen on 127.0.0.1"))?;
            let proxy_port = listener
                .local_addr()
                .map_err(setup("cannot listen on 127.0.0.1"))?
                .port();
            let password = random_password()?;
            let shared = shared(Some(Login::new(&password)));
            let task = runtime.spawn(accept(Arc::clone(&shared), listener, None));
            Ok((
                EgressProxy { task, shared },
                EgressChild {
                    mode,
                    proxy_port,
                    gateway_port,
                    password: Some(password),
                    #[cfg(target_os = "linux")]
                    listeners: None,
                },
            ))
        }
    }
}

fn random_password() -> Result<String, EgressError> {
    use rand_core::RngCore as _;
    let mut bytes = [0u8; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| EgressError::Setup(format!("no random numbers: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Wait until the child sent the listeners of its namespace, then accept
/// connections on them. Ends when the child or its command is gone before
/// that.
#[cfg(target_os = "linux")]
async fn accept_in_namespace(
    shared: Arc<Shared>,
    channel: tokio::net::UnixStream,
    gateway_port: Option<u16>,
) {
    let expected = 1 + usize::from(gateway_port.is_some());
    let received = channel
        .async_io(tokio::io::Interest::READABLE, || {
            crate::linux::listener::receive(&channel, expected)
        })
        .await;
    drop(channel);
    let listeners = received.and_then(|fds| {
        fds.into_iter()
            .flatten()
            .map(|fd| {
                let listener = std::net::TcpListener::from(fd);
                listener.set_nonblocking(true)?;
                TcpListener::from_std(listener)
            })
            .collect::<std::io::Result<Vec<_>>>()
    });
    let mut listeners = match listeners {
        Ok(listeners) => listeners.into_iter(),
        Err(e) => {
            // Without a listener the child has no network.
            tracing::warn!(label = %shared.options.label, error = %e, "ENTANGLE-E0673: no listener for the egress proxy");
            return;
        }
    };
    if let Some(proxy) = listeners.next() {
        accept(shared, proxy, listeners.next().zip(gateway_port)).await;
    }
}

/// Accept connections until the task is aborted. Aborting it drops the set
/// and with it every connection.
async fn accept(shared: Arc<Shared>, proxy: TcpListener, gateway: Option<(TcpListener, u16)>) {
    let mut open: JoinSet<()> = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            r = proxy.accept() => r.map(|(stream, _)| (stream, None)),
            r = accept_gateway(gateway.as_ref()) => r.map(|(s, port)| (s, Some(port))),
            // A session lasts for hours: forget connections that ended.
            Some(_) = open.join_next(), if !open.is_empty() => continue,
        };
        let (stream, forward_to) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::debug!(error = %e, "egress proxy: accept failed");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        let admission = if shared.login.is_some() {
            Admission::Waiting(shared.waiting.enter())
        } else {
            match shared.places() {
                Some(places) => Admission::Placed(places),
                None => continue,
            }
        };
        let shared = Arc::clone(&shared);
        open.spawn(async move {
            let _ = stream.set_nodelay(true);
            match forward_to {
                Some(port) => {
                    let _admission = admission;
                    forward(stream, port).await;
                }
                None => serve(&shared, stream, admission).await,
            }
        });
    }
}

async fn accept_gateway(gateway: Option<&(TcpListener, u16)>) -> std::io::Result<(TcpStream, u16)> {
    match gateway {
        Some((listener, port)) => listener.accept().await.map(|(s, _)| (s, *port)),
        None => std::future::pending().await,
    }
}

/// Copy between a connection to the gateway port in the namespace and the
/// gateway itself, which checks its own bearer token.
async fn forward(client: TcpStream, port: u16) {
    if let Ok(gateway) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
        let _ = gateway.set_nodelay(true);
        relay(client, gateway).await;
    }
}

/// Which side ended a direction of a connection.
enum End {
    /// The reader has nothing more to send.
    Finished,
    ReadFailed,
    WriteFailed,
}

/// Copy until the reader ends or a side fails.
async fn copy(
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
) -> End {
    let mut buf = vec![0u8; BUFFER];
    loop {
        match from.read(&mut buf).await {
            Ok(0) => {
                let _ = to.shutdown().await;
                return End::Finished;
            }
            Ok(n) => {
                if to.write_all(&buf[..n]).await.is_err() {
                    return End::WriteFailed;
                }
            }
            Err(_) => return End::ReadFailed,
        }
    }
}

/// Copy in both directions until both have ended.
///
/// A server may answer and close while the client still sends, as the gateway
/// does with a request that is too large. The client gets that answer: the
/// other direction is copied to its end before the connection is closed.
///
/// No idle timeout: the answer of a model pauses for minutes. The connection
/// ends with either side or with the proxy.
async fn relay(mut client: TcpStream, mut server: TcpStream) {
    {
        let (client_read, client_write) = client.split();
        let (server_read, server_write) = server.split();
        let up = copy(client_read, server_write);
        let down = copy(server_read, client_write);
        tokio::pin!(up, down);
        let (mut up_open, mut down_open) = (true, true);
        while up_open || down_open {
            tokio::select! {
                end = &mut up, if up_open => {
                    if matches!(end, End::ReadFailed) {
                        return;
                    }
                    up_open = false;
                }
                end = &mut down, if down_open => match end {
                    End::Finished => down_open = false,
                    End::ReadFailed => break,
                    End::WriteFailed => return,
                }
            }
        }
    }
    close(&mut client).await;
}

/// How to answer the client.
enum Protocol {
    Tunnel,
    /// The request head to send to the server.
    Forward(Vec<u8>),
    Socks,
}

/// Why a destination was not reached.
enum Failure {
    Refused(RefusalReason),
    Unreachable(String),
}

async fn serve(shared: &Shared, stream: TcpStream, admission: Admission) {
    let mut client = Buffered::new(stream);
    let request = async {
        let negotiation = negotiate(&mut client, shared.login.as_ref());
        match timeout(shared.options.limits.handshake, negotiation).await {
            Ok(Ok(Some(asked))) => Some(asked),
            Ok(Ok(None)) => {
                close(&mut client.stream).await;
                None
            }
            Ok(Err(_)) | Err(_) => None,
        }
    };
    let (asked, places) = match admission {
        Admission::Placed(places) => (request.await, Some(places)),
        Admission::Waiting(mut place) => {
            let asked = tokio::select! {
                asked = request => asked,
                _ = &mut place.evicted => return,
            };
            drop(place);
            // With the password. One over the limit is closed.
            (asked, shared.places())
        }
    };
    let (Some((protocol, destination)), Some(_places)) = (asked, places) else {
        return;
    };
    let reached = match &destination {
        Some(destination) => shared.connect(destination).await,
        None => Err(Failure::Refused(RefusalReason::Malformed)),
    };
    let (mut client, early) = client.into_parts();
    let (mut server, server_early) = match reached {
        Ok(reached) => reached,
        Err(failure) => {
            let error = shared.report(destination.as_ref(), failure);
            let answer = match (protocol, &error) {
                (Protocol::Socks, EgressError::Refused { .. }) => {
                    socks::reply(socks::REFUSED).to_vec()
                }
                (Protocol::Socks, _) => socks::reply(socks::UNREACHABLE).to_vec(),
                (_, EgressError::Refused { .. }) => {
                    http::reply("403 Forbidden", "", &error.to_string())
                }
                _ => http::reply("502 Bad Gateway", "", &error.to_string()),
            };
            let _ = client.write_all(&answer).await;
            return close(&mut client).await;
        }
    };
    let sent = match protocol {
        Protocol::Tunnel => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
        }
        Protocol::Socks => client.write_all(&socks::reply(socks::OK)).await,
        Protocol::Forward(head) => server.write_all(&head).await,
    };
    if sent.is_err()
        || server.write_all(&early).await.is_err()
        || client.write_all(&server_early).await.is_err()
    {
        return;
    }
    relay(client, server).await;
}

/// Close a connection after a last answer. Bytes that the client still sends
/// are read for a moment: closing with unread bytes would reset the
/// connection, and the client could lose the answer.
async fn close(stream: &mut TcpStream) {
    let _ = stream.shutdown().await;
    let drain = async {
        let mut buf = vec![0u8; BUFFER];
        while matches!(stream.read(&mut buf).await, Ok(1..)) {}
    };
    let _ = timeout(Duration::from_secs(2), drain).await;
}

/// Read what the client wants. `Ok(None)`: it was answered already. An inner
/// `None` stands for a malformed destination.
async fn negotiate(
    client: &mut Buffered,
    login: Option<&Login>,
) -> std::io::Result<Option<(Protocol, Option<Destination>)>> {
    if client.peek().await? == socks::VERSION {
        return Ok(socks::negotiate(client, login)
            .await?
            .map(|destination| (Protocol::Socks, destination)));
    }
    let bad = || {
        http::reply(
            "400 Bad Request",
            "",
            "this is not a request to an HTTP proxy",
        )
    };
    let head = match client.head().await {
        Ok(head) => head,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            client.stream.write_all(&bad()).await?;
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let request = http::Request::parse(&head);
    if let (Some(request), Some(login)) = (&request, login) {
        if !login.accepts_header(request.header("proxy-authorization")) {
            let answer = http::reply(
                "407 Proxy Authentication Required",
                "Proxy-Authenticate: Basic realm=\"entangle\"\r\n",
                "the user name and password are in the proxy variables",
            );
            client.stream.write_all(&answer).await?;
            return Ok(None);
        }
    }
    match request.and_then(|r| r.asked()) {
        Some(Asked::Tunnel(destination)) => Ok(Some((Protocol::Tunnel, destination))),
        Some(Asked::Forward(destination, head)) => Ok(Some((Protocol::Forward(head), destination))),
        None => {
            client.stream.write_all(&bad()).await?;
            Ok(None)
        }
    }
}

impl Shared {
    /// The places for one more connection, or `None` when a limit is reached.
    fn places(&self) -> Option<Places> {
        let own = Arc::clone(&self.connections).try_acquire_owned().ok()?;
        let all = if self.options.limits.shared {
            Some(SHARED_CONNECTIONS.try_acquire().ok()?)
        } else {
            None
        };
        Some((own, all))
    }

    /// Count and log a refusal; the error to show the client.
    fn report(&self, destination: Option<&Destination>, failure: Failure) -> EgressError {
        // Never the bytes of a request that could not be parsed.
        let destination = destination.map_or_else(|| "<malformed>".to_owned(), |d| d.to_string());
        let reason = match failure {
            Failure::Unreachable(reason) => {
                return EgressError::Unreachable {
                    destination,
                    reason,
                }
            }
            Failure::Refused(reason) => reason,
        };
        let log = {
            let mut refusals = lock(&self.refusals);
            refusals.record(destination.clone(), reason)
                && refusals.entries.len() <= self.options.limits.logged_refusals
        };
        let error = EgressError::Refused {
            destination,
            reason,
        };
        if log {
            tracing::warn!(target: "entangle::egress", plugin = %self.options.label, "{error}");
        }
        error
    }

    /// Check `dest` against the scope and connect to it. Returns the
    /// connection and the bytes that arrived with it.
    async fn connect(&self, dest: &Destination) -> Result<(TcpStream, Vec<u8>), Failure> {
        let rules = &self.options.rules;
        let allowed = self
            .options
            .scope
            .check(dest, rules.classify)
            .map_err(Failure::Refused)?;
        let limit = self.options.limits.connect;
        if let Allowed::Address(ip) = allowed {
            if (rules.own_address)(SocketAddr::new(ip, dest.port())) {
                return Err(Failure::Refused(RefusalReason::OwnAddress));
            }
        }
        if let Some(upstream) = &self.options.upstream {
            if upstream.applies_to(dest) {
                return match timeout(limit, upstream.connect(dest)).await {
                    Ok(reached) => reached.map_err(Failure::Unreachable),
                    Err(_) => Err(Failure::Unreachable("your proxy did not answer".into())),
                };
            }
        }
        let addresses = match allowed {
            Allowed::Address(ip) => vec![ip],
            Allowed::Name { private } => self.resolve(dest.host(), private).await?,
        };
        self.dial(&addresses, dest.port())
            .await
            .map(|s| (s, vec![]))
    }

    /// The usable addresses of an allowed name.
    async fn resolve(&self, name: &str, private: bool) -> Result<Vec<IpAddr>, Failure> {
        let known = {
            let pins = lock(&self.pins);
            pins.get(name)
                .filter(|p| p.until.is_none_or(|t| Instant::now() < t))
                .map(|p| p.addresses.clone())
        };
        let addresses = match known {
            Some(addresses) => addresses,
            None => {
                let found = self.look_up(name).await?;
                self.pin(name, found)
            }
        };
        let mut usable = Vec::new();
        let mut refused = None;
        for ip in addresses {
            match self.options.rules.check_resolved(ip, private) {
                Ok(()) => usable.push(ip),
                Err(reason) => refused = refused.or(Some(reason)),
            }
        }
        match (usable.is_empty(), refused) {
            (true, Some(reason)) => Err(Failure::Refused(reason)),
            (true, None) => Err(Failure::Unreachable("the name has no address".into())),
            _ => Ok(usable),
        }
    }

    async fn look_up(&self, name: &str) -> Result<Vec<IpAddr>, Failure> {
        let query = async {
            // Never closed.
            let own = Arc::clone(&self.lookups).acquire_owned().await.ok();
            let all = LOOKUPS.acquire().await.ok();
            let resolver = Arc::clone(&self.options.rules.resolver);
            let name = name.to_owned();
            // A lookup cannot be cancelled. It keeps its places until it
            // returns, also when nobody waits for it any more.
            tokio::task::spawn_blocking(move || {
                let _places = (own, all);
                resolver(&name)
            })
            .await
        };
        match timeout(self.options.limits.connect, query).await {
            Ok(Ok(Ok(addresses))) => Ok(addresses),
            Ok(Ok(Err(e))) => Err(Failure::Unreachable(format!(
                "the name was not resolved: {e}"
            ))),
            Ok(Err(e)) => Err(Failure::Unreachable(format!("the lookup failed: {e}"))),
            Err(_) => Err(Failure::Unreachable(
                "the name was not resolved in time".into(),
            )),
        }
    }

    /// Remember the addresses of `name`, so that a later answer cannot lead
    /// somewhere else, and return those to use. When the table is full they
    /// serve this connection only.
    fn pin(&self, name: &str, addresses: Vec<IpAddr>) -> Vec<IpAddr> {
        if addresses.is_empty() {
            return addresses;
        }
        let now = Instant::now();
        let mut pins = lock(&self.pins);
        let live = |p: &Pin| p.until.is_none_or(|t| now < t);
        // Another connection may have resolved the name meanwhile.
        if let Some(p) = pins.get(name).filter(|p| live(p)) {
            return p.addresses.clone();
        }
        if pins.len() >= MAX_PINS {
            pins.retain(|_, p| live(p));
        }
        if pins.len() < MAX_PINS {
            pins.insert(
                name.to_owned(),
                Pin {
                    addresses: addresses.clone(),
                    until: self.options.pin_ttl.map(|ttl| now + ttl),
                },
            );
        }
        addresses
    }

    async fn dial(&self, addresses: &[IpAddr], port: u16) -> Result<TcpStream, Failure> {
        let deadline = tokio::time::Instant::now() + self.options.limits.connect;
        let mut last = None;
        let count = addresses.len().min(MAX_ADDRESSES);
        for (i, ip) in addresses.iter().take(count).enumerate() {
            let addr = SocketAddr::new(*ip, port);
            // Asked again for every connection: addresses of this host change.
            if (self.options.rules.own_address)(addr) {
                last = last.or(Some(Failure::Refused(RefusalReason::OwnAddress)));
                continue;
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            // An address that does not answer leaves time for the others.
            let share = left / u32::try_from(count - i).unwrap_or(1);
            last = Some(match timeout(share, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(e)) => Failure::Unreachable(e.to_string()),
                Err(_) => Failure::Unreachable("no answer".into()),
            });
        }
        Err(last.unwrap_or_else(|| Failure::Unreachable("no address".into())))
    }
}
