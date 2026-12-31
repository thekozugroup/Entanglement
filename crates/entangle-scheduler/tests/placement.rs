//! Where the dispatcher sends a task (spec §7.3): by hardware, plugins, load
//! and cost, with this node as a candidate; what happens when a node does not
//! have the plugin any more; and what a refusal says.
//!
//! Every node runs a real kernel behind a real `RemoteTaskServer`. They are
//! reached through an in-process link that can make a node misbehave.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_mesh_iroh::IrohPeer;
use entangle_runtime::{Kernel, KernelConfig, LifecyclePhase};
use entangle_scheduler::capability::CapabilityGate;
use entangle_scheduler::transport::{DialTarget, Link, LinkError, Outbound, StreamIo};
use entangle_scheduler::wire::{decode_request, ControlAction, RequestFrame};
use entangle_scheduler::{
    AttemptKind, DispatchError, DispatchResult, Dispatcher, NodeCapabilities, Offer,
    RemoteDispatch, RemoteTaskServer, ReportPoller, ReportStatus, ReputationReason, RetryCause,
    SpeculationConfig, StaticAllowlist, TransportKind, TransportRouter, WorkerInfo, WorkerPool,
};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, RevocationSet, TrustEntry};
use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;
use entangle_types::resource::{GpuBackend, GpuRequirement};
use entangle_types::task::{IntegrityPolicy, OneShotTask, PolicyKind, RetryPolicy};
use parking_lot::{Mutex, RwLock};

const WASM: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");
/// Reads a clock.
const STRESS: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/stress.wasm");
const GIB: u64 = 1 << 30;
const TTL: Duration = Duration::from_secs(3600);

/// How a node treats what it is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Behaviour {
    #[default]
    Normal,
    /// Knows no reports.
    NoReports,
    /// Takes a task, and then its connection dies.
    DiesOnTask,
    /// The same, once the test says so ([`Net::die`]).
    DiesLater,
    /// The same for the next task only.
    DiesOnce,
    /// Takes the next task and then sends nothing, until the submitter gives up.
    SilentOnce,
    /// Takes a task and answers this much later.
    Slow(Duration),
    /// Takes everything and never answers.
    Silent,
    /// Takes a task and does nothing until this is changed, then behaves as it
    /// says then.
    Hold,
    /// This node has too many tasks open there, so none is sent.
    Full,
}

struct Node {
    id: PeerId,
    key: [u8; 32],
    kernel: Arc<Kernel>,
    server: Arc<RemoteTaskServer>,
}

/// The network of the submitter `me`.
struct Net {
    me: PeerId,
    nodes: HashMap<PeerId, ([u8; 32], Arc<RemoteTaskServer>)>,
    behaviour: Mutex<HashMap<PeerId, Behaviour>>,
    log: Mutex<Vec<(PeerId, &'static str)>>,
    die: tokio::sync::Notify,
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Net")
    }
}

#[async_trait::async_trait]
impl Link for Net {
    fn kind(&self) -> TransportKind {
        TransportKind::Iroh
    }
    fn target(&self, peer: &PeerId) -> Option<DialTarget> {
        let (key, _) = self.nodes.get(peer)?;
        let addr = "127.0.0.1:9".parse().ok()?;
        Some(DialTarget::Iroh(IrohPeer::new(*key, addr)))
    }
    async fn request(
        &self,
        target: &DialTarget,
        outbound: &Outbound<'_>,
    ) -> Result<Vec<u8>, LinkError> {
        let peer = target.peer_id();
        let frame = outbound.frame();
        let kind = match decode_request(&frame).expect("a frame").frame {
            RequestFrame::Task(_) => "task",
            RequestFrame::Control(c) if c.action == ControlAction::Cancel => "cancel",
            RequestFrame::Control(_) => "report",
        };
        let behaviour = || {
            let set = self.behaviour.lock().get(&peer).copied();
            set.unwrap_or_default()
        };
        if kind == "task" && behaviour() == Behaviour::Full {
            return Err(LinkError::NoPlace(Duration::from_secs(1)));
        }
        self.log.lock().push((peer, kind));
        while kind == "task" && behaviour() == Behaviour::Hold {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        match behaviour() {
            Behaviour::Silent => std::future::pending().await,
            Behaviour::DiesOnTask if kind == "task" => {
                return Err(LinkError::Transport("connection lost".into()));
            }
            Behaviour::DiesLater if kind == "task" => {
                self.die.notified().await;
                return Err(LinkError::Transport("connection lost".into()));
            }
            Behaviour::DiesOnce if kind == "task" => {
                self.behaviour.lock().remove(&peer);
                return Err(LinkError::Transport("connection lost".into()));
            }
            Behaviour::SilentOnce if kind == "task" => {
                self.behaviour.lock().remove(&peer);
                return Err(LinkError::Silent("the worker sent nothing".into()));
            }
            Behaviour::Slow(d) if kind == "task" => tokio::time::sleep(d).await,
            Behaviour::NoReports if kind == "report" => {
                let no = entangle_scheduler::RemoteTaskResponse::err(
                    entangle_scheduler::RemoteErrorCode::MalformedRequest,
                    "unknown",
                );
                return Ok(entangle_scheduler::wire::encode_response(&no).expect("encode"));
            }
            _ => {}
        }
        let (_, server) = &self.nodes[&peer];
        Ok(server.handle(self.me, frame).await)
    }
    async fn open_stream(&self, _target: &DialTarget) -> Result<StreamIo, LinkError> {
        Err(LinkError::Connect("no streams here".into()))
    }
}

fn hardware(id: PeerId, name: &str) -> WorkerInfo {
    WorkerInfo {
        peer_id: id,
        display_name: name.into(),
        cpu_cores: 2.0,
        memory_bytes: 8 * GIB,
        gpu: None,
        npu: None,
        network_bandwidth_bps: 0,
        rtt_ms: 1,
        load: 0.0,
        cost: 1.0,
        custom: Default::default(),
    }
}

/// A submitter, some workers, and one signed plugin that nobody has loaded.
struct World {
    net: Arc<Net>,
    nodes: Vec<Node>,
    me: PeerId,
    kernel: Arc<Kernel>,
    /// The keyring of `kernel`, and the publisher in it.
    keyring: Arc<RwLock<Keyring>>,
    publisher: IdentityKeyPair,
    pool: WorkerPool,
    remote: Arc<RemoteDispatch>,
    reports: Arc<ReportPoller>,
    plugin: PluginId,
    package: tempfile::TempDir,
}

impl World {
    fn new(workers: usize) -> Self {
        Self::with_plugin(
            workers,
            "tier = 1\nruntime = \"wasm\"\n",
            "plugin.wasm",
            WASM,
        )
    }

    /// The plugin has this in its manifest, and this program in `file_name`.
    fn with_plugin(workers: usize, manifest: &str, file_name: &str, program: &[u8]) -> Self {
        let publisher = IdentityKeyPair::generate();
        let mut keyring = Keyring::new();
        keyring.add(TrustEntry {
            fingerprint: publisher.fingerprint(),
            public_key: *publisher.public().as_bytes(),
            publisher_name: "placement".into(),
            added_at: 0,
            note: String::new(),
        });
        let id = format!("{}/demo@0.1.0", publisher.fingerprint_hex());
        let package = tempfile::tempdir().unwrap();
        let manifest = format!("[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\n{manifest}");
        let file = |name: &str| package.path().join(name);
        std::fs::write(file("entangle.toml"), &manifest).unwrap();
        std::fs::write(file(file_name), program).unwrap();
        let signature = sign_artifact(program, manifest.as_bytes(), &publisher);
        std::fs::write(
            file(&format!("{file_name}.sig")),
            toml::to_string(&signature).unwrap(),
        )
        .unwrap();

        let kernel = |keyring: Keyring| {
            let keyring = Arc::new(RwLock::new(keyring));
            let config = KernelConfig {
                native: entangle_runtime::NativeConfig {
                    // The sandbox is not what is tested here.
                    allow_unsandboxed: true,
                    ..Default::default()
                },
                ..KernelConfig::default()
            };
            let kernel = Kernel::new(config, Arc::clone(&keyring)).unwrap();
            (Arc::new(kernel), keyring)
        };
        let me = PeerId::from_public_key_bytes(&[0xAA; 32]);
        let pool = WorkerPool::new();
        let nodes: Vec<Node> = (0..workers)
            .map(|i| {
                let identity = IdentityKeyPair::generate();
                let key = *identity.public().as_bytes();
                let id = PeerId::from_public_key_bytes(&key);
                let (kernel, _) = kernel(keyring.clone());
                let info = hardware(id, &format!("w{i}"));
                let gate = CapabilityGate::for_identity(&identity)
                    .unwrap()
                    .require_tokens(false);
                let server = RemoteTaskServer::new(
                    kernel.clone(),
                    Arc::new(StaticAllowlist::new().allow(me)),
                    Arc::new(gate),
                )
                .with_offer(Offer::new(info.clone()))
                .with_capabilities(Arc::new(NodeCapabilities::new(
                    kernel.clone(),
                    info.clone(),
                )));
                pool.upsert(WorkerInfo {
                    memory_bytes: 0,
                    cpu_cores: 1.0,
                    ..info
                });
                Node {
                    id,
                    key,
                    kernel,
                    server: Arc::new(server),
                }
            })
            .collect();
        let net = Arc::new(Net {
            me,
            nodes: nodes
                .iter()
                .map(|n| (n.id, (n.key, n.server.clone())))
                .collect(),
            behaviour: Mutex::default(),
            log: Mutex::default(),
            die: tokio::sync::Notify::new(),
        });
        let router = TransportRouter::new(me).with_link(net.clone() as Arc<dyn Link>);
        let remote = Arc::new(RemoteDispatch::with_router(Arc::new(router)));
        let (kernel, keyring) = kernel(keyring);
        Self {
            net,
            nodes,
            me,
            kernel,
            keyring,
            publisher,
            reports: Arc::new(ReportPoller::new(remote.clone(), pool.clone(), TTL)),
            pool,
            remote,
            plugin: id.parse().unwrap(),
            package,
        }
    }

    async fn load(&self, kernel: &Kernel) {
        kernel
            .load_plugin_from_dir(self.package.path())
            .await
            .expect("load");
    }

    /// Load the plugin on these workers and learn about all of them.
    async fn load_on(&self, workers: &[usize]) {
        for i in workers {
            self.load(&self.nodes[*i].kernel).await;
        }
        self.learn().await;
    }

    /// Revoke the key of the plugin on the submitter.
    async fn revoke(&self) {
        let mut set = RevocationSet::new();
        set.revoke(
            self.publisher.fingerprint(),
            "",
            0,
            &IdentityKeyPair::generate(),
        )
        .unwrap();
        self.keyring.write().apply_revocations(&set);
        self.kernel.apply_revocations().await.unwrap();
    }

    /// Wait until `n` tasks were sent.
    async fn until_sent(&self, n: usize) {
        let start = Instant::now();
        while self.sent("task") < n {
            assert!(start.elapsed() < Duration::from_secs(60), "nothing sent");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn learn(&self) {
        self.reports.refresh(Duration::from_secs(30)).await;
    }

    fn behave(&self, worker: usize, behaviour: Behaviour) {
        self.net
            .behaviour
            .lock()
            .insert(self.nodes[worker].id, behaviour);
    }

    /// The dispatcher of the daemon: this node, with this cost, is a
    /// candidate.
    fn dispatcher(&self, cost: f32) -> Dispatcher {
        let me = WorkerInfo {
            cost,
            ..hardware(self.me, "me")
        };
        Dispatcher::new(self.pool.clone(), self.kernel.clone(), self.me)
            .with_remote(self.remote.clone())
            .with_local(Arc::new(NodeCapabilities::new(self.kernel.clone(), me)))
            .with_reports(self.reports.clone())
    }

    fn task(&self) -> OneShotTask {
        let mut task = OneShotTask::with_defaults(self.plugin.clone(), b"x".to_vec());
        task.retry = RetryPolicy {
            max_attempts: 3,
            backoff_ms: 10,
            max_backoff_ms: 20,
        };
        task
    }

    fn sent(&self, kind: &str) -> usize {
        self.net.log.lock().iter().filter(|l| l.1 == kind).count()
    }

    fn reserved(&self) -> u32 {
        self.nodes
            .iter()
            .map(|n| n.id)
            .chain([self.me])
            .map(|p| self.pool.reserved(&p))
            .sum()
    }
}

fn output(result: &DispatchResult) -> &[u8] {
    &result.output
}

fn refused(err: DispatchError) -> String {
    let text = err.to_string();
    assert!(text.starts_with("ENTANGLE-E0404"), "{text}");
    text
}

/// A task that asks for a GPU runs on no node without one, whichever way the
/// dispatcher comes to choose this node.
#[tokio::test(flavor = "multi_thread")]
async fn a_requirement_holds_for_this_node_too() {
    let w = World::new(1);
    w.load(&w.kernel).await;
    w.load_on(&[0]).await;
    let mut events = w.kernel.bus().subscribe();
    let mut task = w.task();
    task.resources.gpu = Some(GpuRequirement {
        vram_min_bytes: 0,
        backend: GpuBackend::Any,
    });
    let alone = |local: bool| {
        let mut d = Dispatcher::new(WorkerPool::new(), w.kernel.clone(), w.me);
        if local {
            let node = NodeCapabilities::new(w.kernel.clone(), hardware(w.me, "me"));
            d = d.with_local(Arc::new(node));
        }
        d
    };
    for d in [w.dispatcher(1.0), alone(true)] {
        for integrity in [
            IntegrityPolicy::None,
            IntegrityPolicy::Deterministic { replicas: 3 },
        ] {
            let mut task = task.clone();
            task.integrity = integrity;
            let why = refused(d.dispatch_one_shot(task).await.unwrap_err());
            assert!(why.contains("this node: no GPU"), "{why}");
        }
    }
    // A dispatcher that was not told about its node knows no GPU either.
    let err = alone(false).dispatch_one_shot(task).await.unwrap_err();
    assert!(matches!(err, DispatchError::Placement(_)), "{err}");
    assert_eq!(w.sent("task"), 0);
    // What was published so far; a call would have said `Activated`.
    let mut ran = false;
    while let Ok(Ok(e)) = tokio::time::timeout(Duration::from_millis(50), events.recv()).await {
        ran |= e.payload.phase == LifecyclePhase::Activated;
    }
    assert!(!ran, "the kernel ran nothing");
}

#[tokio::test(flavor = "multi_thread")]
async fn this_node_runs_what_fits_here_and_shares_when_it_is_busy() {
    let w = World::new(1);
    w.load(&w.kernel).await;
    w.load_on(&[0]).await;
    let d = w.dispatcher(1.0);
    // Both are idle and could run it: nothing has to be sent.
    let mut task = w.task();
    task.resources.memory_bytes = 2 * GIB;
    let result = d.dispatch_one_shot(task.clone()).await.expect("runs");
    assert_eq!(output(&result), b"Hello, x!");
    assert_eq!(result.chosen.peer_id, w.me);
    assert!(!result.attempts[0].remote);

    // One of the two slots here is taken, so the other node is less busy.
    let _busy = w.pool.hold(w.me);
    let result = d.dispatch_one_shot(task).await.expect("runs");
    assert_eq!(result.chosen.peer_id, w.nodes[0].id);
    assert_eq!(w.reserved(), 1, "only the one held here");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_only_a_worker_has_runs_there() {
    let w = World::new(3);
    w.load_on(&[1]).await;
    let d = w.dispatcher(1.0);
    let result = d.dispatch_one_shot(w.task()).await.expect("runs");
    assert_eq!(result.chosen.peer_id, w.nodes[1].id);
    assert_eq!(w.sent("task"), 1);

    // Loaded a moment ago, after the last report.
    let w = World::new(1);
    w.learn().await;
    w.load(&w.nodes[0].kernel).await;
    let d = w.dispatcher(1.0);
    let result = d.dispatch_one_shot(w.task()).await.expect("runs");
    assert_eq!(result.chosen.peer_id, w.nodes[0].id);
    assert_eq!(w.sent("task"), 1);
}

/// A worker unloaded the plugin after its report. The task moves on, although
/// it may be tried only once, because nothing ran.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_moves_the_task_on_and_costs_no_attempt() {
    let w = World::new(2);
    w.load_on(&[0, 1]).await;
    let first = usize::from(w.nodes[1].id < w.nodes[0].id);
    w.nodes[first].kernel.unload(&w.plugin).await.unwrap();
    let d = w.dispatcher(1.0);
    let mut task = w.task();
    task.retry = RetryPolicy::never();
    let result = d.dispatch_one_shot(task).await.expect("runs");
    assert_eq!(result.chosen.peer_id, w.nodes[1 - first].id);
    assert_eq!(
        result.attempts.iter().map(|a| a.kind).collect::<Vec<_>>(),
        [AttemptKind::First, AttemptKind::Retry(RetryCause::Refused)]
    );
}

/// The only worker with the plugin loses its connection once. The retry goes to
/// a worker that turns out not to have the plugin, and then back to the first,
/// as it would without the second. The refusal uses up none of the two
/// attempts.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_task_goes_back_when_the_others_refuse_it() {
    let w = World::new(2);
    w.behave(1, Behaviour::NoReports);
    w.load_on(&[0]).await;
    w.behave(0, Behaviour::DiesOnce);
    let d = w.dispatcher(1.0);
    let mut task = w.task();
    task.retry.max_attempts = 2;
    let result = d.dispatch_one_shot(task.clone()).await.expect("runs");
    assert_eq!(output(&result), b"Hello, x!");
    let (a, b) = (w.nodes[0].id, w.nodes[1].id);
    let lost = AttemptKind::Retry(RetryCause::LostAfterSend);
    assert_eq!(
        result
            .attempts
            .iter()
            .map(|a| (a.peer, a.kind))
            .collect::<Vec<_>>(),
        [(a, AttemptKind::First), (b, lost), (a, lost)]
    );
    // The lost copy was stopped before anything else ran.
    let log: Vec<_> = w
        .net
        .log
        .lock()
        .iter()
        .filter(|l| l.1 != "report")
        .copied()
        .collect();
    assert_eq!(log, [(a, "task"), (a, "cancel"), (b, "task"), (a, "task")]);
    assert_eq!(w.reserved(), 0);
}

/// As above after silence: the first worker is told to stop, but nothing waits
/// for its answer, and the way back is counted as a retry after silence.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_lost_to_silence_goes_back_when_the_others_refuse_it() {
    let w = World::new(2);
    w.behave(1, Behaviour::NoReports);
    w.load_on(&[0]).await;
    w.behave(0, Behaviour::SilentOnce);
    let d = w.dispatcher(1.0);
    let mut task = w.task();
    task.retry.max_attempts = 2;
    let result = d.dispatch_one_shot(task).await.expect("runs");
    let (a, b) = (w.nodes[0].id, w.nodes[1].id);
    let silent = AttemptKind::Retry(RetryCause::Silent);
    let attempts: Vec<_> = result.attempts.iter().map(|a| (a.peer, a.kind)).collect();
    assert_eq!(
        attempts,
        [(a, AttemptKind::First), (b, silent), (a, silent)]
    );
    let start = std::time::Instant::now();
    while w.sent("cancel") == 0 {
        assert!(start.elapsed() < Duration::from_secs(30), "no cancel");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(w.sent("cancel"), 1);
    assert_eq!(w.reserved(), 0);
}

/// A task that may have run somewhere does not fail with `E0404`, which says
/// that nothing was run.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_that_was_sent_is_not_reported_as_never_run() {
    let w = World::new(2);
    w.behave(1, Behaviour::NoReports);
    w.load_on(&[0]).await;
    w.behave(0, Behaviour::DiesOnTask);
    let d = w.dispatcher(1.0);
    let err = d.dispatch_one_shot(w.task()).await.unwrap_err();
    assert!(
        matches!(&err, DispatchError::RemoteTransport { peer, .. } if *peer == w.nodes[0].id),
        "{err}"
    );
    let text = err.to_string();
    assert!(text.contains("ENTANGLE-E0432"), "{text}");
    assert!(!text.contains("ENTANGLE-E0404"), "{text}");
    assert!(text.contains("this node: plugin not loaded"), "{text}");
    assert!(
        text.contains("refused the task: plugin not loaded"),
        "{text}"
    );
    assert_eq!(w.sent("task"), 4, "three attempts and a refusal");
}

/// This node runs every replica for which there is no other node, also when
/// the others say so only after they were asked.
#[tokio::test(flavor = "multi_thread")]
async fn replicas_that_are_refused_run_here() {
    for replicas in [2, 3] {
        let w = World::new(2);
        for i in 0..2 {
            w.behave(i, Behaviour::NoReports);
        }
        w.learn().await;
        w.load(&w.kernel).await;
        let mut task = w.task();
        task.integrity = IntegrityPolicy::Deterministic { replicas };
        let result = w.dispatcher(1.0).dispatch_one_shot(task.clone()).await;
        let result = result.expect("this node can run them");
        assert_eq!(output(&result), b"Hello, x!");
        assert_eq!(w.sent("task"), 2);
        assert_eq!(result.replicas.len(), usize::from(replicas));
        assert!(result.replicas.iter().all(|r| !r.remote));
        assert_eq!(w.reserved(), 0);

        // Without the plugin here, nobody runs them.
        w.kernel.unload(&w.plugin).await.unwrap();
        let err = w.dispatcher(1.0).dispatch_one_shot(task).await.unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0404"), "{err}");
    }
}

/// Ten workers that give no report and do not have the plugin: the input goes
/// to nine of them, not to more, and not to the same ones with the next task.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_nobody_can_run_stops_moving() {
    let w = World::new(10);
    for i in 0..10 {
        w.behave(i, Behaviour::NoReports);
    }
    w.learn().await;
    let d = w.dispatcher(1.0);
    for (total, named) in [(9, 9), (10, 10), (10, 10)] {
        let why = refused(d.dispatch_one_shot(w.task()).await.unwrap_err());
        assert_eq!(w.sent("task"), total, "{why}");
        assert_eq!(
            why.matches("refused the task: plugin not loaded").count(),
            named,
            "{why}"
        );
    }
    assert_eq!(w.reserved(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn this_node_takes_over_when_a_worker_dies() {
    let w = World::new(1);
    w.load(&w.kernel).await;
    w.load_on(&[0]).await;
    w.behave(0, Behaviour::DiesOnTask);
    // This node costs more, so the worker is first.
    let d = w.dispatcher(5.0);
    let result = d.dispatch_one_shot(w.task()).await.expect("runs here");
    let ran: Vec<_> = result.attempts.iter().map(|a| (a.peer, a.remote)).collect();
    assert_eq!(ran, [(w.nodes[0].id, true), (w.me, false)]);
    assert_eq!(result.chosen.peer_id, w.me);

    // Unless the task names who may run it.
    let mut task = w.task();
    task.integrity = IntegrityPolicy::TrustedExecutor {
        allowlist: vec![w.nodes[0].id],
    };
    let err = d.dispatch_one_shot(task).await.unwrap_err();
    assert!(
        matches!(err, DispatchError::RemoteTransport { .. }),
        "{err}"
    );
    let mut task = w.task();
    let stranger = PeerId::from_public_key_bytes(&[0x77; 32]);
    task.integrity = IntegrityPolicy::TrustedExecutor {
        allowlist: vec![stranger],
    };
    let why = refused(d.dispatch_one_shot(task).await.unwrap_err());
    assert!(why.contains("not known or not trusted"), "{why}");
    assert!(why.contains("this node: not on the allowlist"), "{why}");
}

/// Tasks that start together go to different nodes, and a caller that gives up
/// gives the places back.
#[tokio::test(flavor = "multi_thread")]
async fn tasks_at_the_same_time_spread_and_a_dropped_one_frees_its_place() {
    let w = World::new(3);
    w.load_on(&[0, 1, 2]).await;
    for i in 0..3 {
        w.behave(i, Behaviour::Slow(Duration::from_secs(60)));
    }
    let d = w.dispatcher(1.0);
    let calls: Vec<_> = (0..6)
        .map(|_| {
            let (d, task) = (d.clone(), w.task());
            tokio::spawn(async move { d.dispatch_one_shot(task).await.map(|_| ()) })
        })
        .collect();
    let started = Instant::now();
    while w.sent("task") < 6 {
        assert!(started.elapsed() < Duration::from_secs(20));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for node in &w.nodes {
        assert_eq!(w.pool.reserved(&node.id), 2, "two slots each");
    }
    for call in calls {
        call.abort();
        let _ = call.await;
    }
    while w.reserved() > 0 {
        assert!(started.elapsed() < Duration::from_secs(20));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A backup copy may run here, and is not started on a node without a free
/// slot.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_copy_needs_a_free_slot() {
    let w = World::new(2);
    w.load_on(&[0, 1]).await;
    let slow = usize::from(w.nodes[1].id < w.nodes[0].id);
    w.behave(slow, Behaviour::Slow(Duration::from_millis(1500)));
    let d = w
        .dispatcher(1.0)
        .with_speculation(SpeculationConfig::After(Duration::from_millis(200)));
    let full = [
        w.pool.hold(w.nodes[1 - slow].id),
        w.pool.hold(w.nodes[1 - slow].id),
    ];
    let result = d.dispatch_one_shot(w.task()).await.expect("runs");
    assert_eq!(result.attempts.len(), 1, "{:?}", result.attempts);
    drop(full);

    // Now this node has the plugin and is the dearest.
    w.load(&w.kernel).await;
    let _full = [
        w.pool.hold(w.nodes[1 - slow].id),
        w.pool.hold(w.nodes[1 - slow].id),
    ];
    let d = w
        .dispatcher(5.0)
        .with_speculation(SpeculationConfig::After(Duration::from_millis(200)));
    let result = d.dispatch_one_shot(w.task()).await.expect("runs");
    let ran: Vec<_> = result
        .attempts
        .iter()
        .map(|a| (a.peer, a.outcome.label()))
        .collect();
    assert_eq!(ran, [(w.nodes[slow].id, "cancelled"), (w.me, "used")]);
}

/// The workers alone can decide a replicated task, and one that cannot be
/// decided is not started.
#[tokio::test(flavor = "multi_thread")]
async fn replicas_run_only_where_they_can() {
    let w = World::new(2);
    let mut task = w.task();
    task.integrity = IntegrityPolicy::Deterministic { replicas: 3 };
    w.load_on(&[0]).await;
    let d = w.dispatcher(1.0);
    let why = refused(d.dispatch_one_shot(task.clone()).await.unwrap_err());
    assert!(why.contains("needs 2 nodes, and 1 can run it"), "{why}");
    assert!(why.contains("this node: plugin not loaded; w1"), "{why}");
    assert_eq!(w.sent("task"), 0);

    // Two of three are a majority. The third fails without a call.
    w.load(&w.nodes[1].kernel).await;
    let result = d.dispatch_one_shot(task).await.expect("two agree");
    assert_eq!(output(&result), b"Hello, x!");
    let local = result.replicas.iter().find(|r| !r.remote).unwrap();
    let why = local.status.error().expect("failed");
    assert!(why.contains("ENTANGLE-E0404"), "{why}");
    assert_eq!(w.sent("task"), 2);
    assert_eq!(w.reserved(), 0);
}

/// The preference for this node holds for replicas too.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_runs_here_if_the_task_prefers_this_node() {
    let w = World::new(2);
    w.load(&w.kernel).await;
    w.load_on(&[0, 1]).await;
    let d = w.dispatcher(5.0);
    let mut task = w.task();
    task.integrity = IntegrityPolicy::Deterministic { replicas: 2 };
    let here = |result: &DispatchResult| result.replicas.iter().filter(|r| !r.remote).count();
    let result = d.dispatch_one_shot(task.clone()).await.expect("agree");
    assert_eq!((here(&result), w.sent("task")), (0, 2));

    task.affinity.prefer = vec![w.me];
    let result = d.dispatch_one_shot(task.clone()).await.expect("agree");
    assert_eq!((here(&result), w.sent("task")), (1, 3));
    let peers: Vec<_> = result.replicas.iter().map(|r| r.peer).collect();
    assert_ne!(peers[0], peers[1]);

    // Not before nodes with a free slot, and not before better ones.
    let full = [w.pool.hold(w.me), w.pool.hold(w.me)];
    let result = d.dispatch_one_shot(task.clone()).await.expect("agree");
    assert_eq!(here(&result), 0);
    drop(full);
    task.affinity.prefer = vec![w.nodes[0].id, w.nodes[1].id, w.me];
    let result = d.dispatch_one_shot(task.clone()).await.expect("agree");
    assert_eq!(here(&result), 0);

    // Without the plugin here the preference changes nothing.
    w.kernel.unload(&w.plugin).await.unwrap();
    task.affinity.prefer = vec![w.me];
    let result = d.dispatch_one_shot(task).await.expect("agree");
    assert_eq!(here(&result), 0);
    assert_eq!(w.reserved(), 0);
}

/// The plugin comes to this node while the task is under way. What this node
/// runs is checked here, not only what it had when the task was submitted.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_arrives_during_a_task_is_checked_before_it_runs_here() {
    for replicas in [1, 2] {
        let workers = usize::from(replicas);
        let w = World::with_plugin(
            workers,
            "tier = 1\nruntime = \"wasm\"\n",
            "plugin.wasm",
            STRESS,
        );
        w.load_on(&(0..workers).collect::<Vec<_>>()).await;
        for i in 0..workers {
            w.behave(i, Behaviour::DiesLater);
        }
        let d = w.dispatcher(1.0);
        let mut task = w.task();
        task.input = b"spin:1".to_vec();
        task.integrity = IntegrityPolicy::Deterministic { replicas };
        task.timeout_ms = 60_000;
        let mut events = w.kernel.bus().subscribe();
        let running = tokio::spawn(async move { d.dispatch_one_shot(task).await });
        while w.sent("task") < workers {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        w.load(&w.kernel).await;
        for _ in 0..workers {
            w.net.die.notify_one();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let err = running.await.unwrap().expect_err("it reads a clock");
        // Of several replicas the error names one, which can be a lost one.
        assert!(
            replicas > 1 || err.to_string().contains("ENTANGLE-E0220"),
            "{err}"
        );
        while let Ok(Ok(event)) =
            tokio::time::timeout(Duration::from_millis(50), events.recv()).await
        {
            assert_ne!(event.payload.phase, LifecyclePhase::Activated, "it ran");
        }
    }
}

/// Waiting for reports is part of the time of the task.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_ends_with_the_time_of_the_task() {
    let w = World::new(2);
    w.load(&w.nodes[1].kernel).await;
    for i in 0..2 {
        w.behave(i, Behaviour::NoReports);
    }
    w.learn().await;
    for node in &w.nodes {
        assert_eq!(
            w.pool.snapshot(TTL)[&node.id].status,
            ReportStatus::Unsupported
        );
    }
    // Nobody can run it: the plugin was refused by both.
    for node in &w.nodes {
        w.pool.forget_plugin(&node.id, &w.plugin, 0);
        w.net.behaviour.lock().insert(node.id, Behaviour::Silent);
    }
    let mut task = w.task();
    task.timeout_ms = 400;
    let started = Instant::now();
    refused(w.dispatcher(1.0).dispatch_one_shot(task).await.unwrap_err());
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(200), "{took:?}");
    assert!(took < Duration::from_millis(1500), "{took:?}");
}

/// An excluded peer gets no work, whatever the task says about it, and the
/// error says why.
#[tokio::test(flavor = "multi_thread")]
async fn an_excluded_peer_gets_not_even_a_first_try() {
    let w = World::new(2);
    w.load_on(&[0, 1]).await;
    let d = w.dispatcher(1.0);
    let bad = w.nodes[0].id;
    let reputation = d.verifier().reputation().clone();
    for kind in [PolicyKind::None, PolicyKind::TrustedExecutor] {
        for _ in 0..3 {
            reputation.penalize(&bad, kind, ReputationReason::OversizedOutput);
        }
    }
    for _ in 0..3 {
        let result = d.dispatch_one_shot(w.task()).await.expect("runs");
        assert_eq!(result.chosen.peer_id, w.nodes[1].id);
    }
    let mut task = w.task();
    task.integrity = IntegrityPolicy::TrustedExecutor {
        allowlist: vec![bad],
    };
    let why = refused(d.dispatch_one_shot(task).await.unwrap_err());
    assert!(
        why.contains("reputation for \"trusted-executor\" is excluded (0.73)"),
        "{why}"
    );
}

/// A result that nothing speaks against raises the score of the peer that
/// produced it, but not a single `deterministic` run, whose output nobody
/// compared, and not a run on this node.
#[tokio::test(flavor = "multi_thread")]
async fn successes_are_recorded() {
    let w = World::new(1);
    w.load_on(&[0]).await;
    let d = w.dispatcher(1.0);
    let peer = w.nodes[0].id;
    let reputation = d.verifier().reputation().clone();
    let seen = |kind| {
        let r = reputation.record(&peer, kind);
        (r.correct, r.total)
    };
    reputation.penalize(&peer, PolicyKind::None, ReputationReason::OversizedOutput);
    let before = reputation.get(&peer, PolicyKind::None);
    d.dispatch_one_shot(w.task()).await.expect("runs");
    assert!(reputation.get(&peer, PolicyKind::None) > before);
    assert_eq!(seen(PolicyKind::None), (1, 2));

    let mut task = w.task();
    task.integrity = IntegrityPolicy::TrustedExecutor {
        allowlist: vec![peer],
    };
    d.dispatch_one_shot(task).await.expect("runs");
    assert_eq!(seen(PolicyKind::TrustedExecutor), (1, 1));
    let mut task = w.task();
    task.integrity = IntegrityPolicy::Deterministic { replicas: 1 };
    d.dispatch_one_shot(task).await.expect("runs");
    assert_eq!(seen(PolicyKind::Deterministic), (0, 0));

    w.load(&w.kernel).await;
    let result = d.dispatch_one_shot(w.task()).await.expect("runs");
    assert_eq!(result.chosen.peer_id, w.me);
    assert_eq!(seen(PolicyKind::None), (1, 2));
    assert_eq!(reputation.record(&w.me, PolicyKind::None).total, 0);
}

/// A plugin whose publisher is revoked here is not sent to a worker that still
/// has it, for one replica or several, and also when nobody else has it.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_publisher_is_not_dispatched_to_a_peer() {
    let w = World::new(2);
    w.load(&w.kernel).await;
    w.load_on(&[0, 1]).await;
    let d = w.dispatcher(1.0);
    let busy = w.pool.hold(w.me);
    let result = d.dispatch_one_shot(w.task()).await.expect("runs");
    assert!(result.attempts[0].remote, "a worker takes it before");
    drop(busy);

    w.revoke().await;
    let mut replicated = w.task();
    replicated.integrity = IntegrityPolicy::Deterministic { replicas: 2 };
    for task in [w.task(), replicated] {
        let err = d.dispatch_one_shot(task).await.unwrap_err();
        assert!(err.to_string().starts_with("ENTANGLE-E0951"), "{err}");
    }
    assert_eq!(w.sent("task"), 1, "nothing was sent after the revocation");
}

/// A revocation while a task is with a worker keeps it from going to the next
/// one, after a refusal and as a retry. After the refusal nothing ran, so the
/// error is the revocation; after a loss it is the loss.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_stops_a_task_from_moving_on() {
    for (then, code) in [
        (Behaviour::Normal, "ENTANGLE-E0951"),
        (Behaviour::DiesOnTask, "ENTANGLE-E0432"),
    ] {
        let w = World::new(2);
        w.load_on(&[0, 1]).await;
        w.behave(0, Behaviour::Hold);
        w.behave(1, Behaviour::Hold);
        let (d, task) = (w.dispatcher(1.0), w.task());
        let running = tokio::spawn(async move { d.dispatch_one_shot(task).await });
        w.until_sent(1).await;
        w.revoke().await;
        for i in 0..2 {
            // The first worker refuses the task when it goes on normally.
            if w.net.log.lock().contains(&(w.nodes[i].id, "task")) {
                w.nodes[i].kernel.unload(&w.plugin).await.unwrap();
            }
        }
        w.behave(0, then);
        w.behave(1, then);
        let err = running.await.unwrap().unwrap_err().to_string();
        assert!(err.contains(code), "{err}");
        assert_eq!(w.sent("task"), 1, "{err}");
        assert_eq!(w.reserved(), 0);
    }
}

/// The first worker goes silent, and there is no free place at the second. The
/// first may have run the task, so the error is not the one that says that
/// nothing was sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_task_is_not_reported_as_never_sent() {
    let w = World::new(2);
    w.load_on(&[0, 1]).await;
    let first = usize::from(w.nodes[1].id < w.nodes[0].id);
    w.behave(first, Behaviour::SilentOnce);
    w.behave(1 - first, Behaviour::Full);
    let d = w.dispatcher(1.0);
    let err = d.dispatch_one_shot(w.task()).await.unwrap_err();
    assert!(
        matches!(&err, DispatchError::RemoteTransport { peer, .. } if *peer == w.nodes[first].id),
        "{err}"
    );
    assert!(err.to_string().contains("ENTANGLE-E0432"), "{err}");

    // Nothing was sent at all.
    w.behave(first, Behaviour::Full);
    let err = d.dispatch_one_shot(w.task()).await.unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0332"), "{err}");
    assert_eq!(w.sent("task"), 1);
}

/// A worker does not report a plugin that it runs for no peer. The task stays
/// here also when this node is busier, and nobody is asked for it when only
/// the worker has it. (`cat` answers `\0text` with the output `text`.)
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_with_the_docker_socket_is_not_reported_to_peers() {
    let w = World::with_plugin(
        1,
        "tier = 5\nruntime = \"native\"\n[capabilities]\n\"host.docker-socket\" = {}\n",
        "plugin.bin",
        &std::fs::read("/bin/cat").expect("/bin/cat"),
    );
    w.load_on(&[0]).await;
    let worker = &w.nodes[0];
    let loaded = worker.kernel.inventory();
    assert_eq!(loaded.len(), 1, "the worker has it");
    let snapshot = w.pool.snapshot(TTL);
    let (report, _) = snapshot[&worker.id].report.as_ref().expect("a report");
    assert_eq!((report.plugins.len(), report.plugins_omitted), (0, 0));

    let d = w.dispatcher(9.0);
    let mut task = w.task();
    task.input = b"\0hello".to_vec();
    refused(d.dispatch_one_shot(task.clone()).await.unwrap_err());

    w.load(&w.kernel).await;
    let _busy = [w.pool.hold(w.me), w.pool.hold(w.me)];
    let result = d.dispatch_one_shot(task).await.expect("runs here");
    assert_eq!(output(&result), b"hello");
    assert_eq!(result.chosen.peer_id, w.me);
    assert_eq!(w.sent("task"), 0);
}
