//! How long a remote task may run, how a lost worker is noticed, and how a
//! missed deadline stops the work (spec §7.1 `deadline`, §7.6), over real
//! `mesh.iroh` and `mesh.tailscale` transports on loopback.
//!
//! Every behaviour is checked on both transports. In most tests the
//! intervals are scaled down: a worker says that it still runs a task every
//! 250 ms (1.5 s to 5 s in a daemon, by the timeout of the task) and is taken
//! for lost after 2 s of silence (6 s to 20 s).
//!
//! A network that silently drops everything is, over `mesh.tailscale`, a proxy
//! between the two nodes that stops forwarding and closes nothing. Over
//! `mesh.iroh` a proxy does not separate two nodes of one host, because iroh
//! finds the direct path next to it. There, everything of one node, its QUIC
//! endpoint included, runs on a single thread that is blocked ([`Machine`]):
//! the other node gets no packet and no error, as behind a dead network.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_mesh_iroh::{IrohPeer, MeshIroh, MeshIrohConfig, MeshTransport, ALPN_SCHEDULER};
use entangle_mesh_tailscale::{
    AclMode, AddressPolicy, LivenessSnapshot, MeshTailscale, MeshTailscaleConfig, ProtocolHandler,
    RequestHandler, RequestProtocol, TailnetState, TailscaleStatus,
};
use entangle_observability::catalog::names;
use entangle_observability::Registry;
use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::transport::{DialTarget, Link, LinkError, Outbound, StreamIo};
use entangle_scheduler::wire::{
    decode_request, decode_response, encode_request, encode_response, RemoteOutcome, RemoteRequest,
    RemoteTaskResponse, RequestFrame,
};
use entangle_scheduler::work_unit::policy_hash;
use entangle_scheduler::{
    CapabilityGate, DispatchError, Dispatcher, IrohLink, PeerDirectory, PolicyEnvelope,
    RemoteAttempt, RemoteDispatch, RemoteErrorCode, RemoteTaskServer, RetryCause, StaticAllowlist,
    StaticTokens, TailscaleLink, TransportKind, TransportRouter, WorkerInfo, WorkerPool,
};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::errors::EntangleError;
use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;
use entangle_types::task::{IntegrityPolicy, OneShotTask, RetryPolicy, TaskId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// How often the workers here say that they still run a task.
const RUNNING: Duration = Duration::from_millis(250);

/// How long a worker may send nothing here.
const SILENCE: Duration = Duration::from_secs(2);

/// The transports' own request timeout here, far below what the tasks take.
const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);

/// Ceiling on any single wait, so that a hang is a named failure.
const LIMIT: Duration = Duration::from_secs(40);

async fn within<F: std::future::Future>(what: &str, fut: F) -> F::Output {
    tokio::time::timeout(LIMIT, fut)
        .await
        .unwrap_or_else(|_| panic!("{what} did not finish within {LIMIT:?}"))
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    within(what, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

fn peer_of(key: &IdentityKeyPair) -> PeerId {
    PeerId::from_public_key_bytes(key.public().as_bytes())
}

// ── transports ──────────────────────────────────────────────────────────────

fn iroh_config() -> MeshIrohConfig {
    MeshIrohConfig {
        alpn: ALPN_SCHEDULER.to_vec(),
        request_timeout: REQUEST_TIMEOUT,
        ..MeshIrohConfig::loopback()
    }
}

fn tailnet_config() -> MeshTailscaleConfig {
    MeshTailscaleConfig {
        acl_mode: AclMode::TrustTailnet,
        port: 0,
        bind_ip: [127, 0, 0, 1].into(),
        // Loopback is not a tailnet address.
        address_policy: AddressPolicy::Any,
        max_frame_bytes: entangle_mesh_iroh::MAX_FRAME_BYTES,
        handshake_timeout: Duration::from_secs(10),
        request_timeout: REQUEST_TIMEOUT,
        ..MeshTailscaleConfig::default()
    }
}

/// The transport a test runs over.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Via {
    Iroh,
    Tailscale,
}

impl Via {
    fn label(self) -> &'static str {
        match self {
            Self::Iroh => "iroh",
            Self::Tailscale => "tailscale",
        }
    }
}

/// What answers the requests of a worker.
enum Service {
    Tasks(Arc<RemoteTaskServer>),
    /// Any other answer, without frames in between.
    Raw(RawAnswer),
}

type RawAnswer = Arc<
    dyn Fn(Vec<u8>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<u8>> + Send>>
        + Send
        + Sync,
>;

struct RawHandler(RawAnswer);

#[async_trait::async_trait]
impl RequestHandler for RawHandler {
    async fn handle(&self, _peer: PeerId, payload: Vec<u8>) -> Vec<u8> {
        (self.0)(payload).await
    }
}

/// Serve `service` as `key` over `via`; returns the address to dial.
async fn serve(via: Via, key: &IdentityKeyPair, service: Service) -> SocketAddr {
    match via {
        Via::Iroh => {
            let iroh = Arc::new(MeshIroh::start(iroh_config(), key).await.expect("endpoint"));
            let addr = iroh.local_addrs()[0];
            match service {
                Service::Tasks(server) => {
                    tokio::spawn(entangle_scheduler::serve_tasks(iroh, server));
                }
                Service::Raw(answer) => {
                    tokio::spawn(entangle_mesh_iroh::serve(iroh, move |_, bytes| {
                        answer(bytes)
                    }));
                }
            }
            addr
        }
        Via::Tailscale => {
            let tailnet = MeshTailscale::start(key, tailnet_config())
                .await
                .expect("listener");
            let addr = tailnet.local_addr();
            match service {
                Service::Tasks(server) => {
                    tokio::spawn(entangle_scheduler::serve_tailscale(
                        tailnet,
                        Some(server),
                        None,
                    ));
                }
                Service::Raw(answer) => {
                    let handler: Arc<dyn ProtocolHandler> =
                        Arc::new(RequestProtocol(Arc::new(RawHandler(answer))));
                    tokio::spawn(async move {
                        tailnet
                            .serve_protocols(vec![(ALPN_SCHEDULER.to_vec(), handler)])
                            .await;
                    });
                }
            }
            addr
        }
    }
}

// ── a worker ────────────────────────────────────────────────────────────────

/// A worker that runs the `stress.wasm` plugin (`spin:<ms>` computes for that
/// long) for one submitter.
struct Worker {
    key: IdentityKeyPair,
    peer_id: PeerId,
    server: Arc<RemoteTaskServer>,
    metrics: Registry,
    addr: SocketAddr,
    plugin: PluginId,
    _package: tempfile::TempDir,
}

impl Worker {
    async fn start(via: Via, publisher: &IdentityKeyPair, submitter: PeerId) -> Self {
        Self::start_with(via, publisher, submitter, Some(RUNNING)).await
    }

    /// [`Worker::start`] with another interval; `None`: the one of a daemon.
    async fn start_with(
        via: Via,
        publisher: &IdentityKeyPair,
        submitter: PeerId,
        running: Option<Duration>,
    ) -> Self {
        let public = publisher.public();
        let mut keyring = Keyring::new();
        keyring.add(TrustEntry {
            fingerprint: public.fingerprint(),
            public_key: *public.as_bytes(),
            publisher_name: "test-publisher".into(),
            added_at: 0,
            note: String::new(),
        });
        let kernel = Arc::new(Kernel::new(KernelConfig::default(), keyring).expect("kernel"));
        let package = tempfile::tempdir().expect("tempdir");
        let plugin = write_stress_package(package.path(), publisher);
        kernel
            .load_plugin_from_dir(package.path())
            .await
            .expect("plugin loads");

        let key = IdentityKeyPair::generate();
        let metrics = Registry::new();
        let mut server = RemoteTaskServer::new(
            kernel,
            Arc::new(StaticAllowlist::new().allow(submitter)),
            Arc::new(CapabilityGate::for_identity(&key).expect("gate")),
        )
        .with_metrics(metrics.clone());
        if let Some(interval) = running {
            server = server.with_running_interval(interval);
        }
        let server = Arc::new(server);
        let addr = serve(via, &key, Service::Tasks(Arc::clone(&server))).await;
        Self {
            peer_id: peer_of(&key),
            key,
            server,
            metrics,
            addr,
            plugin,
            _package: package,
        }
    }

    /// How many requests over `via` ended with `outcome`.
    fn served(&self, via: Via, outcome: &str) -> f64 {
        self.metrics
            .value(
                names::REMOTE_SERVE,
                &[("outcome", outcome), ("transport", via.label())],
            )
            .unwrap_or(0.0)
    }

    async fn until_running(&self) {
        until("the worker runs the task", || {
            self.server.in_flight_len() == 1
        })
        .await;
    }
}

fn write_stress_package(dir: &std::path::Path, publisher: &IdentityKeyPair) -> PluginId {
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-host/tests/fixtures/stress.wasm"
    ))
    .expect("stress fixture");
    let id = format!("{}/stress@0.1.0", publisher.fingerprint_hex());
    let manifest = format!(
        "[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n\
         description = \"task deadline test plugin\"\n"
    );
    std::fs::write(dir.join("entangle.toml"), &manifest).expect("manifest");
    std::fs::write(dir.join("plugin.wasm"), &wasm).expect("wasm");
    let bundle = sign_artifact(&wasm, manifest.as_bytes(), publisher);
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&bundle).expect("bundle"),
    )
    .expect("signature");
    id.parse().expect("plugin id")
}

// ── the submitter ───────────────────────────────────────────────────────────

struct Submitter {
    key: IdentityKeyPair,
    peer_id: PeerId,
    tokens: StaticTokens,
    directory: PeerDirectory,
    link: Arc<dyn Link>,
    tailnet: Option<MeshTailscale>,
    /// Keeps the tailnet reported as active.
    _liveness: watch::Sender<LivenessSnapshot>,
}

impl Submitter {
    async fn start(via: Via) -> Self {
        Self::start_as(via, &IdentityKeyPair::generate()).await
    }

    /// [`Submitter::start`] with a given identity.
    async fn start_as(via: Via, key: &IdentityKeyPair) -> Self {
        let key = key.clone();
        let directory = PeerDirectory::new();
        let (liveness, active) = watch::channel(LivenessSnapshot {
            state: Some(TailnetState::Active),
            since: None,
            transitions: 1,
        });
        let (link, tailnet): (Arc<dyn Link>, _) = match via {
            Via::Iroh => {
                let iroh = MeshIroh::start(iroh_config(), &key)
                    .await
                    .expect("endpoint");
                let iroh = Arc::new(iroh) as Arc<dyn MeshTransport>;
                let link = IrohLink::new(iroh, Arc::new(directory.clone()));
                (Arc::new(link), None)
            }
            Via::Tailscale => {
                let tailnet = MeshTailscale::start(&key, tailnet_config())
                    .await
                    .expect("listener");
                let link = TailscaleLink::new(tailnet.clone(), active);
                (Arc::new(link), Some(tailnet))
            }
        };
        Self {
            peer_id: peer_of(&key),
            key,
            tokens: StaticTokens::new(),
            directory,
            link,
            tailnet,
            _liveness: liveness,
        }
    }

    /// Learn that the node with `key` is at `addr`, and hold its token.
    async fn learn(&self, key: &IdentityKeyPair, addr: SocketAddr) {
        self.tokens.paired_with(key, self.peer_id).expect("token");
        match &self.tailnet {
            None => self
                .directory
                .insert(IrohPeer::new(*key.public().as_bytes(), addr)),
            Some(tailnet) => {
                let status = TailscaleStatus::parse(
                    r#"{"BackendState":"Running","Self":{"Online":true},"Peer":{"w":{
                        "Online":true,"DNSName":"w.ts.net.","TailscaleIPs":["127.0.0.1"]}}}"#,
                )
                .expect("status");
                let found = tailnet.discover_on_port(&status, addr.port()).await;
                assert_eq!(found.len(), 1, "the worker answers the probe");
            }
        }
    }

    fn client(&self) -> RemoteDispatch {
        self.client_over(Arc::clone(&self.link))
    }

    /// [`Submitter::client_over`] with the silence limit of [`SILENCE`].
    fn client_over(&self, link: Arc<dyn Link>) -> RemoteDispatch {
        self.daemon_client_over(link).with_worker_silence(SILENCE)
    }

    /// A client with the settings of a daemon.
    fn daemon_client_over(&self, link: Arc<dyn Link>) -> RemoteDispatch {
        let router = TransportRouter::new(self.peer_id)
            .with_link(link)
            .with_capability_tokens(Arc::new(self.tokens.clone()));
        RemoteDispatch::with_router(Arc::new(router))
    }
}

fn spin(plugin: &PluginId, ms: u64, timeout_ms: u64) -> OneShotTask {
    let mut task = OneShotTask::with_defaults(plugin.clone(), format!("spin:{ms}").into_bytes());
    task.timeout_ms = timeout_ms;
    task.retry = RetryPolicy::never();
    task
}

async fn attempt(client: &RemoteDispatch, task: &OneShotTask, peer: PeerId) -> RemoteAttempt {
    let envelope = PolicyEnvelope::seal(&task.integrity).expect("seal");
    within(
        "the attempt",
        client.dispatch_attempt(task, peer, &envelope),
    )
    .await
}

// ── a network that can go silent ────────────────────────────────────────────

/// A thread with a tokio runtime of its own, which can be blocked.
struct Machine {
    runtime: tokio::runtime::Handle,
    /// Blocks the thread until it is dropped.
    blocked: Option<std::sync::mpsc::Sender<()>>,
    /// Ends the runtime when it is dropped.
    _power: tokio::sync::oneshot::Sender<()>,
}

impl Machine {
    fn start() -> Self {
        let (power, off) = tokio::sync::oneshot::channel::<()>();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let handle = runtime.handle().clone();
        std::thread::spawn(move || {
            let _ = runtime.block_on(off);
        });
        Self {
            runtime: handle,
            blocked: None,
            _power: power,
        }
    }

    async fn run<T: Send + 'static>(
        &self,
        what: impl std::future::Future<Output = T> + Send + 'static,
    ) -> T {
        within("the other machine", self.runtime.spawn(what))
            .await
            .expect("no panic")
    }

    /// Nothing runs on this machine any more, and it sends and answers
    /// nothing.
    fn block(&mut self) {
        let (release, released) = std::sync::mpsc::channel();
        self.blocked = Some(release);
        self.runtime.spawn(async move {
            let _ = released.recv();
        });
    }
}

/// Forwards TCP connections to a tailnet worker until it is told to stop.
/// Then it forwards nothing and closes nothing.
struct Proxy {
    addr: SocketAddr,
    /// Connections up to this number are cut off.
    cut_up_to: watch::Sender<u64>,
    /// How many connections were made.
    connections: Arc<AtomicU64>,
}

impl Proxy {
    async fn start(worker: SocketAddr) -> Self {
        let (cut_up_to, cut) = watch::channel(0);
        let connections = Arc::new(AtomicU64::new(0));
        let front = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = front.local_addr().expect("addr");
        let count = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((client, _)) = front.accept().await {
                let number = count.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(forward_connection(client, worker, number, cut.clone()));
            }
        });
        Self {
            addr,
            cut_up_to,
            connections,
        }
    }

    /// Forward nothing any more, on old and new connections.
    fn cut(&self) {
        self.cut_up_to.send_replace(u64::MAX);
    }

    /// Forward nothing on the connections made so far.
    fn cut_open_connections(&self) {
        self.cut_up_to
            .send_replace(self.connections.load(Ordering::SeqCst));
    }
}

/// Copy bytes both ways on connection `number`. Once it is cut off, both
/// sockets stay open and neither end is told anything, not even that the
/// other one closed.
async fn forward_connection(
    client: TcpStream,
    worker: SocketAddr,
    number: u64,
    cut: watch::Receiver<u64>,
) {
    let Ok(server) = TcpStream::connect(worker).await else {
        return;
    };
    let (client_read, client_write) = client.into_split();
    let (server_read, server_write) = server.into_split();
    tokio::join!(
        copy_until_cut(client_read, server_write, number, cut.clone()),
        copy_until_cut(server_read, client_write, number, cut),
    );
}

async fn copy_until_cut(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    number: u64,
    cut: watch::Receiver<u64>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = from.read(&mut buf).await.unwrap_or(0);
        if *cut.borrow() >= number {
            // Holds both halves for ever.
            std::future::pending::<()>().await;
        }
        if n == 0 || to.write_all(&buf[..n]).await.is_err() {
            let _ = to.shutdown().await;
            return;
        }
    }
}

// ── tests, each over both transports ────────────────────────────────────────

/// Declare each listed test function once per transport.
macro_rules! over_both_transports {
    ($($name:ident),* $(,)?) => {
        mod over_iroh {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() { super::$name(super::Via::Iroh).await; })*
        }
        mod over_tailscale {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() { super::$name(super::Via::Tailscale).await; })*
        }
    };
}

over_both_transports!(
    a_task_may_run_longer_than_the_transports_request_timeout,
    a_silent_partition_is_noticed_and_may_be_retried,
    a_task_on_a_frozen_worker_is_retried_on_another,
    a_lost_worker_leaves_time_for_a_retry_with_the_settings_of_a_daemon,
    tasks_beyond_this_nodes_places_wait_and_control_frames_do_not,
    a_missed_deadline_stops_the_work,
    a_submitter_that_is_gone_stops_the_work,
    an_answer_is_read_up_to_the_tasks_own_limit,
    a_small_answer_limit_does_not_apply_to_the_request,
    a_peer_of_the_previous_wire_version_gets_a_clear_error,
);

/// The transports here give a request 500 ms. A task that computes for 3 s,
/// inside its own deadline of 30 s, still succeeds, and the running frames
/// keep it from being taken for lost after 2 s.
async fn a_task_may_run_longer_than_the_transports_request_timeout(via: Via) {
    let submitter = Submitter::start(via).await;
    let worker = Worker::start(via, &IdentityKeyPair::generate(), submitter.peer_id).await;
    submitter.learn(&worker.key, worker.addr).await;

    let task = spin(&worker.plugin, 3_000, 30_000);
    let started = Instant::now();
    let done = attempt(&submitter.client(), &task, worker.peer_id).await;
    let replica = done.result.expect("the task has 30 s");
    assert_eq!(replica.output, b"spun");
    assert!(started.elapsed() > SILENCE, "{:?}", started.elapsed());
    assert_eq!(worker.served(via, "ok"), 1.0);
}

/// The network between the nodes drops everything while a task runs, without
/// an error to either side. The submitter notices after the silence limit,
/// long before the task's deadline, and the failure may be retried.
async fn a_silent_partition_is_noticed_and_may_be_retried(via: Via) {
    let submitter = Submitter::start(via).await;
    let submitter_id = submitter.peer_id;
    let mut machine = Machine::start();
    let worker = machine
        .run(async move { Worker::start(via, &IdentityKeyPair::generate(), submitter_id).await })
        .await;
    let network = Proxy::start(worker.addr).await;
    let dialled = match via {
        Via::Iroh => worker.addr,
        Via::Tailscale => network.addr,
    };
    submitter.learn(&worker.key, dialled).await;

    let client = submitter.client();
    let task = spin(&worker.plugin, 30_000, 60_000);
    let peer = worker.peer_id;
    let running = tokio::spawn(async move { attempt(&client, &task, peer).await });
    worker.until_running().await;
    match via {
        Via::Iroh => machine.block(),
        Via::Tailscale => network.cut(),
    }
    let cut = Instant::now();
    let failed = within("noticing the partition", running)
        .await
        .expect("no panic");

    let error = failed.result.expect_err("the worker is unreachable");
    let code = match via {
        Via::Iroh => "ENTANGLE-E0328",
        Via::Tailscale => "ENTANGLE-E0329",
    };
    assert!(error.to_string().contains(code), "{error}");
    assert_eq!(failed.cause, Some(RetryCause::Silent));
    assert!(
        cut.elapsed() < Duration::from_secs(10),
        "{:?}",
        cut.elapsed()
    );
}

/// A worker that took the task and then answers nothing at all is taken for
/// lost, and the dispatcher runs the task on the other one.
async fn a_task_on_a_frozen_worker_is_retried_on_another(via: Via) {
    retried_after_a_frozen_worker(via, Some((RUNNING, SILENCE)), (10, 30_000)).await;
}

/// With the intervals that both sides compute from a timeout of 24 s, the
/// frozen worker is given up after 8 s. That leaves enough of the timeout for
/// a worker that needs 7 s, which is longer than it may be silent then.
async fn a_lost_worker_leaves_time_for_a_retry_with_the_settings_of_a_daemon(via: Via) {
    retried_after_a_frozen_worker(via, None, (7_000, 24_000)).await;
}

/// `scaled`: the running interval and the silence limit, `None` for those of
/// a daemon. The task spins for `spin_ms` and has `timeout_ms`.
async fn retried_after_a_frozen_worker(
    via: Via,
    scaled: Option<(Duration, Duration)>,
    (spin_ms, timeout_ms): (u64, u64),
) {
    let submitter = Submitter::start(via).await;
    let publisher = IdentityKeyPair::generate();
    let running = scaled.map(|(running, _)| running);
    let worker = Worker::start_with(via, &publisher, submitter.peer_id, running).await;

    let frozen_key = IdentityKeyPair::generate();
    let asked = Arc::new(AtomicU64::new(0));
    let requests = Arc::clone(&asked);
    let frozen = serve(
        via,
        &frozen_key,
        Service::Raw(Arc::new(move |_| {
            requests.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        })),
    )
    .await;

    let pool = WorkerPool::new();
    // The frozen worker is by far the better placement.
    for (peer_id, cost, rtt_ms) in [(peer_of(&frozen_key), 1.0, 1), (worker.peer_id, 9.0, 90)] {
        pool.upsert(WorkerInfo {
            peer_id,
            display_name: "w".into(),
            cpu_cores: 8.0,
            memory_bytes: 1 << 34,
            gpu: None,
            npu: None,
            network_bandwidth_bps: 1_000_000_000,
            rtt_ms,
            load: 0.0,
            cost,
            custom: Default::default(),
        });
    }
    let link: Arc<dyn Link> = match via {
        Via::Iroh => {
            submitter.learn(&frozen_key, frozen).await;
            submitter.learn(&worker.key, worker.addr).await;
            Arc::clone(&submitter.link)
        }
        // One discovery round finds one of the two listeners, which differ
        // only by port, so each gets its own link behind a router.
        Via::Tailscale => {
            let second = Submitter::start_as(via, &submitter.key).await;
            submitter.learn(&frozen_key, frozen).await;
            second.learn(&worker.key, worker.addr).await;
            submitter
                .tokens
                .paired_with(&worker.key, submitter.peer_id)
                .expect("token");
            Arc::new(EitherLink {
                first: Arc::clone(&submitter.link),
                second: Arc::clone(&second.link),
                _liveness: second._liveness,
            })
        }
    };
    let mut client = submitter.daemon_client_over(link);
    if let Some((_, silence)) = scaled {
        client = client.with_worker_silence(silence);
    }
    let metrics = Registry::new();
    let kernel = Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).expect("kernel"));
    let dispatcher = Dispatcher::new(pool, kernel, submitter.peer_id)
        .with_strict_remote(true)
        .with_metrics(metrics.clone())
        .with_remote(Arc::new(client));

    let mut task = spin(&worker.plugin, spin_ms, timeout_ms);
    task.retry = RetryPolicy {
        max_attempts: 2,
        backoff_ms: 10,
        max_backoff_ms: 10,
    };
    let done = within("the retry", dispatcher.dispatch_one_shot(task))
        .await
        .expect("the other worker runs it");
    assert_eq!(done.output, b"spun");
    assert!(
        asked.load(Ordering::SeqCst) >= 1,
        "the frozen worker was asked first"
    );
    assert_eq!(
        metrics.value(
            names::SCHEDULER_RETRIES,
            &[("kind", "one_shot"), ("cause", "lost_after_send")],
        ),
        Some(1.0)
    );
}

/// A worker is busy with as many tasks as this node sends it at a time. A
/// control frame still gets its answer at once. A further task waits: it runs
/// when a place is free, and if its own deadline comes first, the error names
/// this node's limit and does not take the worker for unreachable.
async fn tasks_beyond_this_nodes_places_wait_and_control_frames_do_not(via: Via) {
    let submitter = Submitter::start(via).await;
    let key = IdentityKeyPair::generate();
    let peer = peer_of(&key);
    let running = Arc::new(AtomicU64::new(0));
    let (finish, finished) = watch::channel(false);
    let count = Arc::clone(&running);
    let answer: RawAnswer = Arc::new(move |request| {
        let (count, mut finished) = (Arc::clone(&count), finished.clone());
        Box::pin(async move {
            let answer = match decode_request(&request).expect("a request").frame {
                RequestFrame::Control(control) => {
                    RemoteTaskResponse::ack(control.task_id, policy_hash(&IntegrityPolicy::None))
                }
                RequestFrame::Task(task) => {
                    count.fetch_add(1, Ordering::SeqCst);
                    let _ = finished.wait_for(|finish| *finish).await;
                    RemoteTaskResponse::ok(b"done".to_vec(), task.policy_hash, [0xCD; 32])
                }
            };
            encode_response(&answer).expect("encode")
        })
    });
    let addr = serve(via, &key, Service::Raw(answer)).await;
    submitter.learn(&key, addr).await;
    // This worker sends no running frames.
    let client = submitter.client().with_worker_silence(LIMIT);
    let plugin: PluginId = "0123456789abcdef0123456789abcdef/demo@1.0.0"
        .parse()
        .expect("plugin id");
    let start = |timeout_ms: u64| {
        let (client, task) = (client.clone(), spin(&plugin, 0, timeout_ms));
        tokio::spawn(async move { attempt(&client, &task, peer).await })
    };

    // Three quarters of the 16 connections that a peer accepts.
    let busy: Vec<_> = (0..12).map(|_| start(60_000)).collect();
    until("the places are taken", || {
        running.load(Ordering::SeqCst) == 12
    })
    .await;

    let late = start(2_000);
    let patient = start(60_000);
    client
        .send_cancel(peer, TaskId::from_bytes([9; 16]), Duration::from_secs(10))
        .await
        .expect("a control frame does not wait behind tasks");

    let late = within("the deadline", late).await.expect("no panic");
    let error = late.result.expect_err("no place was free").to_string();
    assert!(error.contains("ENTANGLE-E0332"), "{error}");
    assert!(error.contains("this node's own limit"), "{error}");
    assert_eq!(late.cause, None, "nothing is wrong with the worker");
    assert_eq!(
        running.load(Ordering::SeqCst),
        12,
        "no task was sent beyond the limit"
    );

    finish.send_replace(true);
    for task in busy.into_iter().chain([patient]) {
        let done = within("a task", task).await.expect("no panic");
        assert_eq!(done.result.expect("an answer").output, b"done");
    }
}

/// A link that waits a second before it connects for its first request, so
/// that the worker starts a task that much later than the submitter counts
/// from.
#[derive(Debug)]
struct Late(Arc<dyn Link>, AtomicBool);

impl Late {
    fn new(link: &Arc<dyn Link>) -> Arc<Self> {
        Arc::new(Self(Arc::clone(link), AtomicBool::new(false)))
    }
}

#[async_trait::async_trait]
impl Link for Late {
    fn kind(&self) -> TransportKind {
        self.0.kind()
    }
    fn target(&self, peer: &PeerId) -> Option<DialTarget> {
        self.0.target(peer)
    }
    async fn request(
        &self,
        target: &DialTarget,
        outbound: &Outbound<'_>,
    ) -> Result<Vec<u8>, LinkError> {
        if !self.1.swap(true, Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        self.0.request(target, outbound).await
    }
    async fn open_stream(&self, target: &DialTarget) -> Result<StreamIo, LinkError> {
        self.0.open_stream(target).await
    }
}

/// Two links of one transport, each knowing its own peers.
#[derive(Debug)]
struct EitherLink {
    first: Arc<dyn Link>,
    second: Arc<dyn Link>,
    /// Keeps the second link's tailnet reported as active.
    _liveness: watch::Sender<LivenessSnapshot>,
}

impl EitherLink {
    fn of(&self, peer: &PeerId) -> &Arc<dyn Link> {
        if self.first.target(peer).is_some() {
            &self.first
        } else {
            &self.second
        }
    }
}

#[async_trait::async_trait]
impl Link for EitherLink {
    fn kind(&self) -> TransportKind {
        self.first.kind()
    }
    fn target(&self, peer: &PeerId) -> Option<DialTarget> {
        self.of(peer).target(peer)
    }
    async fn request(
        &self,
        target: &DialTarget,
        outbound: &Outbound<'_>,
    ) -> Result<Vec<u8>, LinkError> {
        self.of(&target.peer_id()).request(target, outbound).await
    }
    async fn open_stream(&self, target: &DialTarget) -> Result<StreamIo, LinkError> {
        self.of(&target.peer_id()).open_stream(target).await
    }
}

/// The submitter's deadline passes a second before the worker's own timeout
/// would. The attempt ends as a timeout, which is not retried, and the worker
/// stops computing without reaching its own timeout.
async fn a_missed_deadline_stops_the_work(via: Via) {
    let submitter = Submitter::start(via).await;
    let worker = Worker::start(via, &IdentityKeyPair::generate(), submitter.peer_id).await;
    submitter.learn(&worker.key, worker.addr).await;

    let client = submitter
        .client_over(Late::new(&submitter.link))
        .with_overhead(Duration::ZERO);
    let task = spin(&worker.plugin, 30_000, 2_500);
    let peer = worker.peer_id;
    let running = tokio::spawn(async move { attempt(&client, &task, peer).await });
    worker.until_running().await;
    let failed = within("the deadline", running).await.expect("no panic");

    let error = failed.result.expect_err("the task takes 30 s");
    assert!(error.to_string().contains("ENTANGLE-E0331"), "{error}");
    assert_eq!(failed.cause, None, "a timeout is never retried");
    until("the worker stops", || worker.server.in_flight_len() == 0).await;
    assert_eq!(
        worker.served(via, "execution"),
        0.0,
        "the worker stopped before its own timeout"
    );
    assert_eq!(
        worker.served(via, "abandoned") + worker.served(via, "cancelled"),
        1.0
    );
}

/// The caller of a dispatch goes away. The worker notices and stops.
async fn a_submitter_that_is_gone_stops_the_work(via: Via) {
    let submitter = Submitter::start(via).await;
    let worker = Worker::start(via, &IdentityKeyPair::generate(), submitter.peer_id).await;
    submitter.learn(&worker.key, worker.addr).await;

    let client = submitter.client();
    let task = spin(&worker.plugin, 30_000, 60_000);
    let peer = worker.peer_id;
    let running = tokio::spawn(async move { attempt(&client, &task, peer).await });
    worker.until_running().await;
    running.abort();
    until("the worker stops", || worker.server.in_flight_len() == 0).await;
    assert_eq!(worker.served(via, "abandoned"), 1.0);
}

/// The submitter's machine disappears without a word. Over iroh the worker
/// notices when the connection's idle timeout (30 s) ends, and stops. Over
/// the tailnet it would notice only when the operating system gives up the
/// TCP connection, which this file does not cover.
#[tokio::test(flavor = "multi_thread")]
async fn a_submitter_that_vanished_stops_the_work_over_iroh() {
    let via = Via::Iroh;
    let mut machine = Machine::start();
    let submitter = machine.run(Submitter::start(via)).await;
    let worker = Worker::start(via, &IdentityKeyPair::generate(), submitter.peer_id).await;
    submitter.learn(&worker.key, worker.addr).await;

    let client = submitter.client();
    let task = spin(&worker.plugin, 60_000, 60_000);
    let peer = worker.peer_id;
    machine
        .runtime
        .spawn(async move { attempt(&client, &task, peer).await });
    worker.until_running().await;
    machine.block();
    // Longer than `LIMIT`, which leaves little room after the 30 s.
    let stopped = tokio::time::timeout(Duration::from_secs(55), async {
        while worker.server.in_flight_len() > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    stopped.await.expect("the worker stops");
    assert_eq!(worker.served(via, "abandoned"), 1.0);
}

/// An answer larger than the task may return is refused from its declared
/// length: its body is neither read nor decoded (here it is not even an
/// answer).
async fn an_answer_is_read_up_to_the_tasks_own_limit(via: Via) {
    refused_as_too_large(via, 8).await;
}

/// The limit for the answer may be smaller than the request, and the refusal
/// is still the answer's fault.
async fn a_small_answer_limit_does_not_apply_to_the_request(via: Via) {
    refused_as_too_large(via, 512 * 1024).await;
}

async fn refused_as_too_large(via: Via, input_len: usize) {
    const DECLARED: usize = 1024 * 1024;
    let submitter = Submitter::start(via).await;
    let key = IdentityKeyPair::generate();
    let answer = Service::Raw(Arc::new(|_| Box::pin(async { vec![0xAB; DECLARED] })));
    let addr = serve(via, &key, answer).await;
    submitter.learn(&key, addr).await;

    let plugin = "0123456789abcdef0123456789abcdef/demo@1.0.0"
        .parse()
        .expect("plugin id");
    let mut task = OneShotTask::with_defaults(plugin, vec![7; input_len]);
    task.max_output_bytes = 1024;
    let refused = attempt(&submitter.client(), &task, peer_of(&key)).await;
    match refused.result {
        Err(DispatchError::OutputSizeExceeded(EntangleError::OutputSizeExceeded {
            declared,
            actual,
            ..
        })) => assert_eq!((declared, actual), (1024, DECLARED as u64)),
        other => panic!("expected OutputSizeExceeded, got {other:?}"),
    }
}

/// Wire version 2 had no running frames. Either way round, the two versions
/// refuse each other at once and say why.
async fn a_peer_of_the_previous_wire_version_gets_a_clear_error(via: Via) {
    let submitter = Submitter::start(via).await;

    // This node submits to a v2 worker, which answers "unsupported version"
    // in its own version.
    let old_key = IdentityKeyPair::generate();
    let answer = Service::Raw(Arc::new(|_| Box::pin(async { vec![2, 2, 1, 0] })));
    let old = serve(via, &old_key, answer).await;
    submitter.learn(&old_key, old).await;
    let plugin: PluginId = "0123456789abcdef0123456789abcdef/demo@1.0.0"
        .parse()
        .expect("plugin id");
    let task = OneShotTask::with_defaults(plugin, b"x".to_vec());
    let refused = attempt(&submitter.client(), &task, peer_of(&old_key)).await;
    let error = refused.result.expect_err("v2 is not v4").to_string();
    assert!(error.contains("ENTANGLE-E0330"), "{error}");
    assert!(error.contains("version 2 (this node speaks 4)"), "{error}");
    assert_eq!(
        refused.cause,
        Some(entangle_scheduler::RetryCause::Refused),
        "it did no work, so another worker is asked"
    );

    // A v2 submitter asks this node.
    let worker = Worker::start(via, &IdentityKeyPair::generate(), submitter.peer_id).await;
    submitter.learn(&worker.key, worker.addr).await;
    let mut request = RemoteRequest::for_task(&task).expect("seal");
    request.v = 2;
    let frame = encode_request(&request).expect("encode");
    let build = || frame.clone();
    let target = submitter.link.target(&worker.peer_id).expect("target");
    let raw = within(
        "the refusal",
        submitter.link.request(&target, &Outbound::new(&build)),
    )
    .await
    .expect("an answer");
    match decode_response(&raw, 0).expect("a response").outcome {
        RemoteOutcome::Err { code, message } => {
            assert_eq!(code, RemoteErrorCode::UnsupportedVersion);
            assert!(
                message.contains("version 2 (this node speaks 4)"),
                "{message}"
            );
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// ── tailscale only ──────────────────────────────────────────────────────────

/// The connection of a running task goes silent, but new ones work. The
/// deadline passes before the silence limit, and the `Cancel` frame on a new
/// connection stops the worker, which cannot see that the submitter closed
/// the old one.
///
/// (Over iroh the same node pair shares one path, so there a proxy cannot cut
/// off one connection only. `remote::tests` checks that the frame is sent
/// whatever the transport.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_frame_on_a_new_connection_stops_an_overdue_task() {
    let via = Via::Tailscale;
    let submitter = Submitter::start(via).await;
    let worker = Worker::start(via, &IdentityKeyPair::generate(), submitter.peer_id).await;
    let network = Proxy::start(worker.addr).await;
    submitter.learn(&worker.key, network.addr).await;

    let client = submitter
        .client_over(Late::new(&submitter.link))
        .with_overhead(Duration::ZERO)
        .with_worker_silence(Duration::from_secs(20));
    let task = spin(&worker.plugin, 30_000, 4_000);
    let peer = worker.peer_id;
    let running = tokio::spawn(async move { attempt(&client, &task, peer).await });
    worker.until_running().await;
    network.cut_open_connections();
    let failed = within("the deadline", running).await.expect("no panic");
    let error = failed.result.expect_err("the task takes 30 s");
    assert!(error.to_string().contains("ENTANGLE-E0331"), "{error}");
    until("the worker stops", || worker.server.in_flight_len() == 0).await;
    // Not its own timeout ("execution"), which was a second later.
    until("the outcome is counted", || {
        worker.served(via, "cancelled") + worker.served(via, "execution") == 1.0
    })
    .await;
    assert_eq!(worker.served(via, "cancelled"), 1.0);
}
