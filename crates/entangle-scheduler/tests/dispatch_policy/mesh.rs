//! A submitter and its workers: real task servers and dispatchers, joined by
//! a link in this process that shows every frame to the test.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use entangle_mesh_iroh::IrohPeer;
use entangle_runtime::Kernel;
use entangle_scheduler::capability::{CapabilityGate, StaticTokens};
use entangle_scheduler::transport::{DialTarget, Link, LinkError, Outbound, StreamIo};
use entangle_scheduler::wire::{decode_request, RequestFrame};
use entangle_scheduler::{
    Dispatcher, Offer, RemoteDispatch, RemoteTaskServer, StaticAllowlist, TransportKind,
    TransportRouter, WorkerInfo, WorkerPool,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use entangle_types::task::{OneShotTask, RetryPolicy};
use parking_lot::Mutex;

use super::support::{peer_of, Publisher};

/// Changes the answer of a worker on its way to the submitter. When it leaves
/// nothing, the connection is lost.
pub type Tamper = Arc<dyn Fn(Vec<u8>) -> Vec<u8> + Send + Sync>;

pub struct Worker {
    pub peer: PeerId,
    pub kernel: Arc<Kernel>,
    pub server: Arc<RemoteTaskServer>,
    key: [u8; 32],
    tamper: Mutex<Option<Tamper>>,
    unreachable: AtomicBool,
}

impl Worker {
    /// Let every connection to this worker fail before it gets a request.
    pub fn cannot_be_reached(&self) {
        self.unreachable.store(true, Ordering::SeqCst);
    }

    /// Let `tamper` change every answer of this worker.
    pub fn answers_through(&self, tamper: impl Fn(Vec<u8>) -> Vec<u8> + Send + Sync + 'static) {
        *self.tamper.lock() = Some(Arc::new(tamper));
    }
}

/// The link of the submitter to all workers.
pub struct Wire {
    from: PeerId,
    workers: HashMap<PeerId, Arc<Worker>>,
    /// The id of every task that a worker got.
    tasks: Mutex<Vec<(PeerId, [u8; 16])>>,
}

impl std::fmt::Debug for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Wire")
    }
}

#[async_trait::async_trait]
impl Link for Wire {
    fn kind(&self) -> TransportKind {
        TransportKind::Iroh
    }
    fn target(&self, peer: &PeerId) -> Option<DialTarget> {
        let worker = self.workers.get(peer)?;
        let addr = "127.0.0.1:9".parse().ok()?;
        Some(DialTarget::Iroh(IrohPeer::new(worker.key, addr)))
    }
    async fn request(
        &self,
        target: &DialTarget,
        outbound: &Outbound<'_>,
    ) -> Result<Vec<u8>, LinkError> {
        let worker = Arc::clone(&self.workers[&target.peer_id()]);
        if worker.unreachable.load(Ordering::SeqCst) {
            return Err(LinkError::Connect("nobody answers".into()));
        }
        let frame = outbound.frame();
        if let Ok(request) = decode_request(&frame) {
            if let RequestFrame::Task(task) = request.frame {
                self.tasks.lock().push((worker.peer, task.task_id));
            }
        }
        let from = self.from;
        let answer = {
            let server = Arc::clone(&worker.server);
            tokio::spawn(async move { server.handle(from, frame).await })
                .await
                .map_err(|e| LinkError::Transport(e.to_string()))?
        };
        let tamper = worker.tamper.lock().clone();
        let answer = match tamper {
            Some(tamper) => tamper(answer),
            None => answer,
        };
        if answer.is_empty() {
            return Err(LinkError::Transport("connection lost".into()));
        }
        Ok(answer)
    }
    async fn open_stream(&self, _target: &DialTarget) -> Result<StreamIo, LinkError> {
        Err(LinkError::Connect("no streams here".into()))
    }
}

pub struct Mesh {
    pub publisher: Publisher,
    pub submitter: PeerId,
    /// The kernel of the submitter, without a plugin.
    pub kernel: Arc<Kernel>,
    pub workers: Vec<Arc<Worker>>,
    pub tokens: StaticTokens,
    pub wire: Arc<Wire>,
}

/// A node with some of everything, which a test changes.
pub fn hardware(peer: PeerId) -> WorkerInfo {
    WorkerInfo {
        peer_id: peer,
        display_name: "worker".into(),
        cpu_cores: 8.0,
        memory_bytes: 16 << 30,
        gpu: None,
        npu: None,
        network_bandwidth_bps: 0,
        rtt_ms: 1,
        load: 0.0,
        cost: 1.0,
        custom: Default::default(),
    }
}

impl Mesh {
    /// Workers that have the given components loaded, all under one plugin
    /// id. `offer` says what each one offers, from its number and
    /// [`hardware`].
    pub async fn new(components: &[&[u8]], offer: impl Fn(usize, WorkerInfo) -> Offer) -> Self {
        let publisher = Publisher::new();
        let submitter = peer_of(&IdentityKeyPair::generate());
        let tokens = StaticTokens::new();
        let mut workers = Vec::new();
        for (i, wasm) in components.iter().enumerate() {
            let identity = IdentityKeyPair::generate();
            let peer = peer_of(&identity);
            let kernel = publisher.kernel();
            publisher.load(&kernel, wasm, "").await;
            tokens.paired_with(&identity, submitter).expect("token");
            let server = RemoteTaskServer::new(
                Arc::clone(&kernel),
                Arc::new(StaticAllowlist::new().allow(submitter)),
                Arc::new(CapabilityGate::for_identity(&identity).expect("gate")),
            )
            .with_offer(offer(i, hardware(peer)));
            workers.push(Arc::new(Worker {
                peer,
                kernel,
                server: Arc::new(server),
                key: *identity.public().as_bytes(),
                tamper: Mutex::new(None),
                unreachable: AtomicBool::new(false),
            }));
        }
        let wire = Arc::new(Wire {
            from: submitter,
            workers: workers.iter().map(|w| (w.peer, Arc::clone(w))).collect(),
            tasks: Mutex::default(),
        });
        Self {
            kernel: publisher.kernel(),
            publisher,
            submitter,
            workers,
            tokens,
            wire,
        }
    }

    /// Workers with [`hardware`].
    pub async fn plain(components: &[&[u8]]) -> Self {
        Self::new(components, |_, hardware| Offer::new(hardware)).await
    }

    pub fn client(&self) -> RemoteDispatch {
        let router = TransportRouter::new(self.submitter)
            .with_link(Arc::clone(&self.wire) as Arc<dyn Link>)
            .with_capability_tokens(Arc::new(self.tokens.clone()));
        RemoteDispatch::with_router(Arc::new(router))
    }

    /// A dispatcher that believes that worker `i` has `describe(i, ..)`, and
    /// prefers the first ones.
    pub fn dispatcher_with(
        &self,
        describe: impl Fn(usize, WorkerInfo) -> WorkerInfo,
    ) -> Dispatcher {
        let pool = WorkerPool::new();
        for (i, worker) in self.workers.iter().enumerate() {
            let mut info = describe(i, hardware(worker.peer));
            info.cost += i as f32 / 10.0;
            pool.upsert(info);
        }
        Dispatcher::new(pool, Arc::clone(&self.kernel), self.submitter)
            .with_strict_remote(true)
            .with_remote(Arc::new(self.client()))
    }

    pub fn dispatcher(&self) -> Dispatcher {
        self.dispatcher_with(|_, info| info)
    }

    pub fn task(&self, input: &[u8]) -> OneShotTask {
        let mut task = OneShotTask::with_defaults(self.publisher.id(), input.to_vec());
        task.timeout_ms = 20_000;
        task.retry = RetryPolicy {
            max_attempts: 1,
            ..RetryPolicy::default()
        };
        task
    }

    /// Load `wasm` on `kernel` instead of what it has, with `extra` lines in
    /// the manifest.
    pub async fn replace(&self, kernel: &Kernel, wasm: &[u8], extra: &str) {
        let _ = kernel.unload(&self.publisher.id()).await;
        self.publisher.load(kernel, wasm, extra).await;
    }

    /// How many tasks worker `i` got.
    pub fn tasks_of(&self, i: usize) -> usize {
        let peer = self.workers[i].peer;
        self.wire
            .tasks
            .lock()
            .iter()
            .filter(|(p, _)| *p == peer)
            .count()
    }

    pub fn task_ids(&self) -> Vec<[u8; 16]> {
        self.wire.tasks.lock().iter().map(|(_, id)| *id).collect()
    }
}
