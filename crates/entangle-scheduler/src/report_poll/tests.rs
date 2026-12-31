use std::sync::atomic::{AtomicUsize, Ordering};

use entangle_mesh_iroh::{IrohPeer, MeshIrohError, RefusalReason};

use super::*;
use crate::remote::PeerAllowlist;
use crate::report::{WorkerReport, REPORT_VERSION};
use crate::transport::{DialTarget, Link, LinkError, Outbound, StreamIo, TransportKind};
use crate::wire::{
    decode_request, encode_response, ControlFrame, RemoteErrorCode, RemoteRequest,
    RemoteTaskResponse,
};
use crate::{TransportRouter, WorkerInfo};

const TTL: Duration = Duration::from_secs(3600);

fn peer(b: u8) -> PeerId {
    PeerId::from_public_key_bytes(&[b; 32])
}

fn worker(p: PeerId) -> WorkerInfo {
    WorkerInfo {
        peer_id: p,
        display_name: "w".into(),
        cpu_cores: 1.0,
        memory_bytes: 0,
        gpu: None,
        npu: None,
        network_bandwidth_bps: 0,
        rtt_ms: 1,
        load: 0.0,
        cost: 1.0,
        custom: Default::default(),
    }
}

fn report(cores: f32) -> WorkerReport {
    WorkerReport {
        v: REPORT_VERSION,
        cpu_cores: cores,
        memory_bytes: 1,
        gpu: None,
        npu: None,
        cost: 1.0,
        task_slots: 4,
        running_tasks: 0,
        free_stream_slots: 0,
        plugins: vec![],
        plugins_omitted: 0,
        custom: vec![],
    }
}

#[derive(Clone, Debug)]
enum Answer {
    Report(f32),
    Bytes(Vec<u8>),
    Refuse(RemoteErrorCode),
    /// Closes the connection after the handshake.
    Close(RefusalReason),
    /// Accepts the question and never answers.
    Silence,
    After(Duration, f32),
}

/// Answers the question for a report, for peers 1 to 200.
#[derive(Debug, Default)]
struct Peers {
    answers: Mutex<HashMap<PeerId, Answer>>,
    asked: Mutex<Vec<PeerId>>,
    open: AtomicUsize,
    most_open: AtomicUsize,
}

impl Peers {
    fn set(&self, p: PeerId, answer: Answer) {
        self.answers.lock().insert(p, answer);
    }

    fn times(&self, p: PeerId) -> usize {
        self.asked.lock().iter().filter(|a| **a == p).count()
    }
}

struct Leave<'a>(&'a AtomicUsize);

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl Link for Peers {
    fn kind(&self) -> TransportKind {
        TransportKind::Iroh
    }
    fn target(&self, p: &PeerId) -> Option<DialTarget> {
        let key = (0..=255u8).map(|b| [b; 32]);
        let key = key
            .into_iter()
            .find(|k| PeerId::from_public_key_bytes(k) == *p)?;
        let addr = "127.0.0.1:9".parse().ok()?;
        Some(DialTarget::Iroh(IrohPeer::new(key, addr)))
    }
    async fn request(
        &self,
        target: &DialTarget,
        outbound: &Outbound<'_>,
    ) -> Result<Vec<u8>, LinkError> {
        let p = target.peer_id();
        let request = decode_request(&outbound.frame()).expect("a frame");
        assert_eq!(
            request,
            RemoteRequest::control(ControlFrame::capabilities())
        );
        self.asked.lock().push(p);
        let open = self.open.fetch_add(1, Ordering::Relaxed) + 1;
        self.most_open.fetch_max(open, Ordering::Relaxed);
        let _leave = Leave(&self.open);
        let answer = self.answers.lock().get(&p).cloned();
        let response = match answer {
            Some(Answer::Bytes(bytes)) => return Ok(bytes),
            Some(Answer::Report(cores)) => {
                RemoteTaskResponse::capabilities(report(cores).encode().unwrap())
            }
            Some(Answer::After(d, cores)) => {
                tokio::time::sleep(d).await;
                RemoteTaskResponse::capabilities(report(cores).encode().unwrap())
            }
            Some(Answer::Close(reason)) => {
                return Err(crate::transport::iroh_error(MeshIrohError::Refused {
                    peer: p,
                    reason,
                }))
            }
            Some(Answer::Refuse(code)) => RemoteTaskResponse::err(code, "no"),
            Some(Answer::Silence) | None => std::future::pending().await,
        };
        Ok(encode_response(&response).unwrap())
    }
    async fn open_stream(&self, _target: &DialTarget) -> Result<StreamIo, LinkError> {
        Err(LinkError::Connect("no streams".into()))
    }
}

struct Setup {
    peers: Arc<Peers>,
    pool: WorkerPool,
    poller: Arc<ReportPoller>,
}

fn setup() -> Setup {
    let peers = Arc::new(Peers::default());
    let router = TransportRouter::new(peer(0)).with_link(peers.clone() as Arc<dyn Link>);
    let pool = WorkerPool::new();
    let poller = Arc::new(ReportPoller::new(
        Arc::new(RemoteDispatch::with_router(Arc::new(router))),
        pool.clone(),
        TTL,
    ));
    Setup {
        peers,
        pool,
        poller,
    }
}

impl Setup {
    fn add(&self, b: u8, answer: Answer) -> PeerId {
        self.peers.set(peer(b), answer);
        self.pool.upsert(worker(peer(b)));
        peer(b)
    }

    fn status(&self, p: PeerId) -> ReportStatus {
        self.pool.snapshot(TTL)[&p].status
    }

    fn cores(&self, p: PeerId) -> f32 {
        self.pool.snapshot(TTL)[&p].info.cpu_cores
    }
}

/// Let the tasks run for `secs` of paused time.
async fn pass(secs: u64) {
    tokio::time::sleep(Duration::from_secs(secs)).await;
}

#[tokio::test(start_paused = true)]
async fn a_new_worker_is_asked_at_once_and_then_every_twenty_seconds() {
    let s = setup();
    let run = tokio::spawn(s.poller.clone().run());
    pass(100).await;
    let a = s.add(1, Answer::Report(8.0));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!((s.status(a), s.cores(a)), (ReportStatus::Current, 8.0));
    pass(200).await;
    let times = s.peers.times(a);
    assert!((9..=13).contains(&times), "{times}");

    // A task was refused because its plugin is gone: asked again soon, but
    // not more often than every second.
    pass(3).await;
    let plugin = "0123456789abcdef0123456789abcdef/x@1.0.0".parse().unwrap();
    let before = s.peers.times(a);
    for _ in 0..50 {
        s.pool.forget_plugin(&a, &plugin, 0);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let asked = s.peers.times(a) - before;
    assert!((4..=6).contains(&asked), "{asked}");
    run.abort();
}

/// The nodes that refuse the question are asked rarely, those of another
/// version are not used, and a node that is updated is found.
#[tokio::test(start_paused = true)]
async fn refusals_are_told_apart_and_asked_again_after_ten_minutes() {
    let s = setup();
    let old = s.add(1, Answer::Refuse(RemoteErrorCode::MalformedRequest));
    let mut v2 = encode_response(&RemoteTaskResponse::err(
        RemoteErrorCode::UnsupportedVersion,
        "no",
    ))
    .unwrap();
    v2[0] = 2;
    let other = s.add(2, Answer::Bytes(v2));
    let closed = s.add(3, Answer::Refuse(RemoteErrorCode::NotAuthorized));
    let broken = s.add(
        4,
        Answer::Bytes(encode_response(&RemoteTaskResponse::capabilities(vec![1, 2, 3])).unwrap()),
    );
    let run = tokio::spawn(s.poller.clone().run());
    pass(1).await;
    assert_eq!(s.status(old), ReportStatus::Unsupported);
    assert_eq!(s.status(other), ReportStatus::OtherVersion(2));
    assert_eq!(s.status(closed), ReportStatus::NotAuthorized);
    assert_eq!(s.status(broken), ReportStatus::Failed);

    pass(500).await;
    for p in [old, other, closed] {
        assert_eq!(s.peers.times(p), 1);
    }
    s.peers.set(other, Answer::Report(4.0));
    pass(100).await;
    assert_eq!(s.status(other), ReportStatus::Current);

    // A refresh does not wait for the ten minutes.
    s.peers.set(closed, Answer::Report(2.0));
    pass(11).await;
    s.poller.refresh(Duration::from_secs(2)).await;
    assert_eq!(s.status(closed), ReportStatus::Current);
    run.abort();
}

/// A peer that closes the connection because it does not trust this node gets
/// no task. One that is at its connection limit is a worker that did not
/// answer: it stays a candidate, comes last, and is asked again soon.
#[tokio::test(start_paused = true)]
async fn a_busy_peer_is_not_taken_for_one_without_trust() {
    let s = setup();
    let stranger = s.add(1, Answer::Close(RefusalReason::NotAllowed));
    let busy = s.add(2, Answer::Close(RefusalReason::Busy));
    let run = tokio::spawn(s.poller.clone().run());
    pass(1).await;
    assert_eq!(s.status(stranger), ReportStatus::NotAuthorized);
    assert!(s.status(stranger).refuses_tasks());
    assert_eq!(s.status(busy), ReportStatus::Failed);
    assert!(!s.status(busy).refuses_tasks());

    for p in [stranger, busy] {
        s.peers.set(p, Answer::Report(4.0));
    }
    pass(30).await;
    assert_eq!(s.status(busy), ReportStatus::Current);
    assert_eq!(s.status(stranger), ReportStatus::NotAuthorized);
    assert_eq!(s.peers.times(stranger), 1, "asked every ten minutes");
    run.abort();
}

/// Workers that are switched off take their five seconds each, and the one
/// that answers still keeps its report young.
#[tokio::test(start_paused = true)]
async fn silent_workers_do_not_make_the_reports_of_the_others_old() {
    let s = setup();
    for b in 1..=100 {
        s.add(b, Answer::Silence);
    }
    let alive = s.add(200, Answer::Report(8.0));
    let run = tokio::spawn(s.poller.clone().run());
    pass(80).await;
    for _ in 0..200 {
        pass(1).await;
        let snapshot = s.pool.snapshot(TTL);
        let (_, age) = snapshot[&alive].report.as_ref().expect("a report");
        assert!(*age < crate::worker::REPORT_MAX_AGE, "{age:?}");
    }
    let asked: HashSet<PeerId> = s.peers.asked.lock().iter().copied().collect();
    assert_eq!(asked.len(), 101, "the silent ones get their turn too");
    assert_eq!(s.peers.most_open.load(Ordering::Relaxed), CONCURRENT);
    run.abort();
}

/// Refreshes at the same time ask once, leave out workers that do not
/// answer, and end when the caller has no more time.
#[tokio::test(start_paused = true)]
async fn a_refresh_is_shared_and_bounded() {
    let s = setup();
    let silent = s.add(1, Answer::Silence);
    let run = tokio::spawn(s.poller.clone().run());
    pass(10).await;
    run.abort();
    let _ = run.await;
    assert_eq!(s.status(silent), ReportStatus::Failed);

    let fast = s.add(2, Answer::After(Duration::from_millis(300), 4.0));
    let slow = s.add(3, Answer::After(Duration::from_secs(4), 4.0));
    let started = Instant::now();
    let calls: Vec<_> = (0..5)
        .map(|_| {
            let poller = s.poller.clone();
            tokio::spawn(async move { poller.refresh(Duration::from_secs(1)).await })
        })
        .collect();
    for call in calls {
        call.await.unwrap();
    }
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert_eq!(s.status(fast), ReportStatus::Current);
    assert_eq!(s.status(slow), ReportStatus::None);
    assert_eq!((s.peers.times(fast), s.peers.times(slow)), (1, 1));
    let silent_before = s.peers.times(silent);
    pass(10).await;
    assert_eq!(s.status(slow), ReportStatus::Current, "the round went on");
    assert_eq!(s.peers.times(silent), silent_before);
    s.poller.refresh(Duration::from_secs(1)).await;
    assert_eq!(s.peers.times(fast), 2, "the next one asks again");
}

/// A worker that hangs keeps the call waiting that asked it first. A task that
/// comes meanwhile still learns what the others have now, not what they
/// answered before it was submitted.
#[tokio::test(start_paused = true)]
async fn a_later_refresh_asks_the_workers_that_have_answered_already() {
    let s = setup();
    let quick = s.add(1, Answer::Report(1.0));
    let hanging = s.add(2, Answer::Silence);
    let first = {
        let poller = s.poller.clone();
        tokio::spawn(async move { poller.refresh(Duration::from_secs(4)).await })
    };
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(s.cores(quick), 1.0);

    // Something changes there, and then a call comes.
    s.peers.set(quick, Answer::Report(8.0));
    s.poller.refresh(Duration::from_secs(1)).await;
    assert_eq!(s.cores(quick), 8.0);
    assert_eq!((s.peers.times(quick), s.peers.times(hanging)), (2, 1));

    // Many at once ask once more, and not before a second has passed.
    s.peers.set(quick, Answer::Report(16.0));
    let started = Instant::now();
    let calls: Vec<_> = (0..20)
        .map(|_| {
            let poller = s.poller.clone();
            tokio::spawn(async move { poller.refresh(Duration::from_secs(1)).await })
        })
        .collect();
    for call in calls {
        call.await.unwrap();
    }
    assert!(started.elapsed() <= Duration::from_secs(1));
    pass(1).await;
    assert_eq!((s.cores(quick), s.peers.times(quick)), (16.0, 3));
    first.await.unwrap();
}

/// Trust that can be taken away.
#[derive(Debug, Default)]
struct Trust(Mutex<HashSet<PeerId>>);

impl PeerAllowlist for Trust {
    fn is_authorized(&self, p: &PeerId) -> bool {
        self.0.lock().contains(p)
    }
}

#[tokio::test(start_paused = true)]
async fn a_worker_without_trust_is_not_asked_and_one_that_left_is_forgotten() {
    let mut s = setup();
    let trust = Arc::new(Trust::default());
    s.pool = s.pool.clone().with_allowlist(trust.clone());
    s.poller = Arc::new(ReportPoller::new(
        s.poller.remote.clone(),
        s.pool.clone(),
        TTL,
    ));
    let a = s.add(1, Answer::Report(8.0));
    let run = tokio::spawn(s.poller.clone().run());
    pass(60).await;
    assert_eq!(s.peers.times(a), 0);
    trust.0.lock().insert(a);
    pass(ASK_INTERVAL.as_secs() + 1).await;
    let times = s.peers.times(a);
    assert!(times > 0);

    s.pool.remove(&a);
    pass(60).await;
    assert_eq!(s.peers.times(a), times);
    assert!(s.poller.asked.lock().is_empty());
    s.pool.upsert(worker(a));
    assert_eq!(s.cores(a), 8.0, "what it said counts until it is asked");
    pass(1).await;
    assert_eq!(s.peers.times(a), times + 1, "which is at once");
    run.abort();
}
