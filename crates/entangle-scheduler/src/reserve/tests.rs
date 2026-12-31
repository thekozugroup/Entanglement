use std::sync::Arc;

use entangle_runtime::{Kernel, KernelConfig};
use entangle_signing::Keyring;
use entangle_types::resource::{GpuBackend, GpuRequirement, NpuRequirement};

use super::*;
use crate::report::{ReportedPlugin, WorkerReport, REPORT_VERSION};
use crate::reputation::ReputationReason;

const TTL: Duration = Duration::from_secs(60);
const PLUGIN: &str = "0123456789abcdef0123456789abcdef/x@1.0.0";
const GIB: u64 = 1 << 30;

fn peer(b: u8) -> PeerId {
    PeerId::from_public_key_bytes(&[b; 32])
}

fn worker(b: u8, cores: f32) -> WorkerInfo {
    WorkerInfo {
        peer_id: peer(b),
        display_name: format!("w{b}"),
        cpu_cores: cores,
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

fn report(slots: u32, running: u32, plugins: &[&str]) -> WorkerReport {
    WorkerReport {
        v: REPORT_VERSION,
        cpu_cores: slots as f32,
        memory_bytes: 8 * GIB,
        gpu: None,
        npu: None,
        cost: 1.0,
        task_slots: slots,
        running_tasks: running,
        free_stream_slots: 1,
        plugins: plugins
            .iter()
            .map(|id| ReportedPlugin {
                id: (*id).to_owned(),
                digest: [0; 32],
                stream: false,
                replaces: vec![],
            })
            .collect(),
        plugins_omitted: 0,
        custom: vec![],
    }
}

/// A pool of `n` workers with `cores` each, and what a request is made of.
struct Setup {
    pool: WorkerPool,
    plugin: PluginId,
    resources: ResourceSpec,
    reputation: ReputationStore,
    exclude: HashSet<PeerId>,
    prefer: Vec<PeerId>,
    component: Option<[u8; 32]>,
}

impl Setup {
    fn new(workers: u8, cores: f32) -> Self {
        let pool = WorkerPool::new();
        for b in 1..=workers {
            pool.upsert(worker(b, cores));
        }
        Self {
            pool,
            plugin: PLUGIN.parse().unwrap(),
            resources: ResourceSpec::default(),
            reputation: ReputationStore::new(),
            exclude: HashSet::new(),
            prefer: Vec::new(),
            component: None,
        }
    }

    fn request(&self) -> PlacementRequest<'_> {
        PlacementRequest {
            plugin: &self.plugin,
            stream: false,
            resources: &self.resources,
            kind: PolicyKind::None,
            allowlist: None,
            prefer: &self.prefer,
            component: self.component.as_ref(),
            exclude: &self.exclude,
            needs_free_slot: false,
        }
    }

    fn view(&self) -> PlacementView<'_> {
        PlacementView {
            ttl: TTL,
            reputation: &self.reputation,
            local: None,
            remote: true,
        }
    }

    fn reserve(&self) -> Reservation {
        self.pool
            .reserve(&self.request(), &self.view())
            .expect("a node")
            .1
    }

    /// The best node now, without keeping the place.
    fn best(&self) -> PeerId {
        self.reserve().peer()
    }

    fn refusal(&self) -> String {
        self.pool
            .reserve(&self.request(), &self.view())
            .expect_err("nobody")
            .to_string()
    }

    fn held(&self, b: u8) -> u32 {
        self.pool.inner.read().held(&peer(b))
    }
}

#[test]
fn tasks_placed_at_the_same_time_spread_over_the_workers() {
    let s = Setup::new(4, 2.0);
    let held: Vec<Reservation> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8).map(|_| scope.spawn(|| s.reserve())).collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    for b in 1..=4 {
        assert_eq!(s.held(b), 2, "worker {b}");
    }
    // Slots are advice: a ninth task goes to a full worker.
    let ninth = s.reserve();
    assert_eq!(ninth.peer(), peer(1).min(peer(2)).min(peer(3)).min(peer(4)));
    // A backup copy is not worth that.
    let backup = PlacementRequest {
        needs_free_slot: true,
        ..s.request()
    };
    let err = s.pool.reserve(&backup, &s.view()).unwrap_err().to_string();
    assert!(err.contains("no free task slot"), "{err}");

    drop((held, ninth));
    for b in 1..=4 {
        assert_eq!(s.held(b), 0, "worker {b}");
    }
    drop(s.pool.reserve(&backup, &s.view()).expect("free again"));
}

#[test]
fn a_count_survives_a_worker_that_leaves_and_returns() {
    let s = Setup::new(1, 2.0);
    let first = s.reserve();
    s.pool.remove(&peer(1));
    s.pool.upsert(worker(1, 2.0));
    assert_eq!(s.held(1), 1);
    drop(first);
    assert_eq!(s.held(1), 0);
    // Counters that nobody uses go away.
    s.pool.remove(&peer(1));
    let other = s.pool.hold(peer(9));
    assert_eq!(s.held(9), 1);
    drop(other);
    s.pool.remove_stale(TTL);
    drop(s.pool.hold(peer(8)));
    assert_eq!(s.held(9), 0);
}

#[test]
fn tasks_of_others_count_and_those_of_this_node_count_once() {
    let s = Setup::new(1, 1.0);
    let mine = [s.pool.hold(peer(1)), s.pool.hold(peer(1))];
    // Three run there, two of them sent by this node.
    s.pool.set_report(&peer(1), report(8, 3, &[PLUGIN]));
    let load = || s.pool.live(TTL)[0].load;
    assert_eq!(load(), 3.0 / 8.0);
    drop(mine);
    assert_eq!(load(), 1.0 / 8.0, "the one of somebody else");
    // More tasks of this node than the report knew.
    let _more: Vec<_> = (0..4).map(|_| s.pool.hold(peer(1))).collect();
    s.pool.set_report(&peer(1), report(8, 0, &[PLUGIN]));
    assert_eq!(load(), 4.0 / 8.0);
}

#[test]
fn the_order_is_silence_then_slots_then_knowledge_then_score() {
    let s = Setup::new(3, 1.0);
    let (a, b, c) = (peer(1), peer(2), peer(3));
    // a is known to have the plugin, the others are not asked yet.
    s.pool.set_report(&a, report(1, 0, &[PLUGIN]));
    assert_eq!(s.best(), a, "known before unknown");
    let on_a = s.pool.hold(a);
    assert_ne!(s.best(), a, "free and unknown before full and known");
    let on_b = s.pool.hold(b);
    assert_eq!(s.best(), c);
    s.pool.set_report_status(&c, ReportStatus::Failed);
    assert_eq!(s.best(), a, "a busy node before one that does not answer");
    let more_on_a = s.pool.hold(a);
    s.pool.set_report(&b, report(1, 0, &[PLUGIN]));
    assert_eq!(s.best(), b, "the lower load among the full ones");
    drop((on_a, on_b, more_on_a));

    // Everybody has it and is idle: the cost decides, then the id.
    for p in [a, b, c] {
        s.pool.set_report(&p, report(1, 0, &[PLUGIN]));
    }
    assert_eq!(s.best(), a.min(b).min(c));
    let mut dear = report(1, 0, &[PLUGIN]);
    dear.cost = 2.0;
    s.pool.set_report(&a.min(b).min(c), dear);
    assert_ne!(s.best(), a.min(b).min(c));
}

/// This node, as a candidate, with no plugin loaded.
fn node(info: WorkerInfo) -> NodeCapabilities {
    let kernel = Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).unwrap());
    NodeCapabilities::new(kernel, info)
}

#[test]
fn every_requirement_has_its_reason() {
    let mut s = Setup::new(1, 2.0);
    let with = |change: fn(&mut WorkerInfo)| {
        let mut info = worker(1, 2.0);
        change(&mut info);
        info
    };
    let gpu = |vram, backend| {
        Some(GpuRequirement {
            vram_min_bytes: vram,
            backend,
        })
    };
    type Ask = fn(&mut ResourceSpec);
    let cases: Vec<(Ask, WorkerInfo, &str)> = vec![
        (
            |r| r.cpu_cores = 4.0,
            worker(1, 2.0),
            "2 CPU cores, 4 asked",
        ),
        (
            |r| r.memory_bytes = 16 * GIB,
            worker(1, 2.0),
            "8.0 GiB memory, 16.0 GiB asked",
        ),
        (
            |r| r.memory_bytes = 16 * GIB,
            with(|w| w.memory_bytes = 0),
            "memory unknown, 16.0 GiB asked",
        ),
        (
            |r| {
                r.gpu = Some(GpuRequirement {
                    vram_min_bytes: 0,
                    backend: GpuBackend::Any,
                })
            },
            worker(1, 2.0),
            "no GPU",
        ),
        (
            |r| {
                r.gpu = Some(GpuRequirement {
                    vram_min_bytes: 4 * GIB,
                    backend: GpuBackend::Cuda,
                })
            },
            WorkerInfo {
                gpu: gpu(2 * GIB, GpuBackend::Metal),
                ..worker(1, 2.0)
            },
            "2.0 GiB GPU memory, 4.0 GiB asked, GPU is Metal, Cuda asked",
        ),
        (
            |r| {
                r.npu = Some(NpuRequirement {
                    vendor: "intel".into(),
                })
            },
            with(|w| {
                w.npu = Some(NpuRequirement {
                    vendor: "apple".into(),
                })
            }),
            "no such NPU",
        ),
    ];
    let id = &peer(1).to_hex()[..8];
    for (ask, has, reason) in cases {
        s.resources = ResourceSpec::default();
        ask(&mut s.resources);
        s.pool.upsert(has);
        assert_eq!(
            s.refusal(),
            format!("ENTANGLE-E0404: no node can run {PLUGIN}: w1 ({id}...): {reason}")
        );
    }

    s.resources = ResourceSpec::default();
    s.pool.upsert(worker(1, 2.0));
    s.pool.set_report(&peer(1), report(2, 0, &[]));
    assert!(s.refusal().ends_with("plugin not loaded"));
    let mut stream = report(2, 0, &[PLUGIN]);
    stream.plugins[0].stream = true;
    s.pool.set_report(&peer(1), stream);
    assert!(s.refusal().ends_with("the plugin is a stream plugin"));
    s.pool.set_report(&peer(1), report(2, 0, &[PLUGIN]));
    for _ in 0..3 {
        s.reputation.penalize(
            &peer(1),
            PolicyKind::None,
            ReputationReason::OversizedOutput,
        );
    }
    assert!(s
        .refusal()
        .ends_with("reputation for \"none\" is excluded (0.73)"));
    s.reputation = ReputationStore::new();
    s.pool
        .set_report_status(&peer(1), ReportStatus::OtherVersion(2));
    assert!(s
        .refusal()
        .ends_with("speaks scheduler protocol 2, this node 4"));
    s.pool
        .set_report_status(&peer(1), ReportStatus::NotAuthorized);
    assert!(s.refusal().ends_with("does not accept work from this node"));
    s.pool.set_report(&peer(1), report(2, 0, &[PLUGIN]));
    s.exclude.insert(peer(1));
    assert!(s.refusal().ends_with("already used for this task"));
    s.exclude.clear();
    let cut_off = PlacementView {
        remote: false,
        ..s.view()
    };
    let err = s.pool.reserve(&s.request(), &cut_off).unwrap_err();
    assert!(
        err.to_string().ends_with("no transport is running"),
        "{err}"
    );

    // An allowlist names what is wrong with each node on it.
    let allowlist = [peer(7)];
    let request = PlacementRequest {
        allowlist: Some(&allowlist),
        ..s.request()
    };
    let err = s.pool.reserve(&request, &s.view()).unwrap_err().to_string();
    assert!(
        err.contains("w1") && err.contains("not on the allowlist"),
        "{err}"
    );
    assert!(err.contains("not known or not trusted"), "{err}");

    // Bandwidth is not measured, so it excludes nobody.
    s.resources.network_bandwidth_bps = u64::MAX;
    assert_eq!(s.best(), peer(1));
}

/// What is assumed of a node of which nothing is known decides where a task
/// goes, but it is not told to the operator as a fact.
#[test]
fn assumed_hardware_is_not_stated_as_a_fact() {
    let mut s = Setup::new(0, 1.0);
    let assumed = WorkerInfo {
        memory_bytes: 0,
        ..worker(1, 1.0)
    };
    s.pool.upsert_unknown(assumed.clone());
    assert_eq!(s.best(), peer(1), "a task that asks for nothing special");
    let asks: [fn(&mut ResourceSpec); 4] = [
        |r| r.cpu_cores = 4.0,
        |r| r.memory_bytes = GIB,
        |r| {
            r.gpu = Some(GpuRequirement {
                vram_min_bytes: 0,
                backend: GpuBackend::Any,
            })
        },
        |r| {
            r.npu = Some(NpuRequirement {
                vendor: String::new(),
            })
        },
    ];
    for ask in asks {
        s.resources = ResourceSpec::default();
        ask(&mut s.resources);
        assert!(
            s.refusal().ends_with("): hardware not known"),
            "{}",
            s.refusal()
        );
    }
    // A source that knows it, and then the worker itself.
    s.resources = ResourceSpec::default();
    s.resources.cpu_cores = 4.0;
    s.pool.upsert(assumed.clone());
    assert!(s.refusal().ends_with("1 CPU cores, 4 asked"));
    s.pool.upsert_unknown(assumed);
    assert!(s.refusal().ends_with("hardware not known"));
    s.pool.set_report(&peer(1), report(2, 0, &[PLUGIN]));
    assert!(s.refusal().ends_with("2 CPU cores, 4 asked"));
}

/// Trust that can be taken away.
#[derive(Debug, Default)]
struct Trust(parking_lot::Mutex<HashSet<PeerId>>);

impl crate::remote::PeerAllowlist for Trust {
    fn is_authorized(&self, p: &PeerId) -> bool {
        self.0.lock().contains(p)
    }
}

/// A worker that lost its trust is chosen in none of the ways there are, from
/// that moment on, although it is still in the pool and the best of all.
#[test]
fn a_worker_without_trust_is_not_chosen() {
    let mut s = Setup::new(3, 1.0);
    let trust = Arc::new(Trust::default());
    trust.0.lock().extend([peer(1), peer(2), peer(3)]);
    s.pool = s.pool.clone().with_allowlist(trust.clone());
    s.pool.set_report(&peer(1), report(8, 0, &[PLUGIN]));
    let all = |s: &Setup| -> HashSet<PeerId> {
        let (chosen, _) = s.pool.reserve_many(9, &s.request(), &s.view());
        chosen.iter().map(|(choice, _)| choice.peer_id).collect()
    };
    let candidates = |s: &Setup| -> HashSet<PeerId> {
        s.pool
            .candidates(&s.request(), &s.view())
            .into_iter()
            .collect()
    };
    let everybody = HashSet::from([peer(1), peer(2), peer(3)]);
    assert_eq!(s.best(), peer(1));
    assert_eq!((all(&s), candidates(&s)), (everybody.clone(), everybody));

    trust.0.lock().remove(&peer(1));
    let rest = HashSet::from([peer(2), peer(3)]);
    assert_ne!(s.best(), peer(1));
    assert_eq!((all(&s), candidates(&s)), (rest.clone(), rest));
    let only = [peer(1)];
    let named = PlacementRequest {
        allowlist: Some(&only),
        ..s.request()
    };
    let err = s.pool.reserve(&named, &s.view()).unwrap_err().to_string();
    assert!(err.contains("not known or not trusted"), "{err}");
}

#[test]
fn a_long_refusal_is_cut_and_names_are_made_harmless() {
    let s = Setup::new(20, 1.0);
    for b in 1..=20 {
        s.pool.set_report(&peer(b), report(1, 0, &[]));
    }
    let text = s.refusal();
    assert_eq!(text.matches("plugin not loaded").count(), 16);
    assert!(text.ends_with("; and 4 more"), "{text}");

    let s = Setup::new(0, 1.0);
    assert!(s.refusal().starts_with("ENTANGLE-E0405"));
    s.pool.upsert(WorkerInfo {
        display_name: "a\u{1b}[2J\u{202e}b".into(),
        ..worker(1, 1.0)
    });
    s.pool.set_report(&peer(1), report(1, 0, &[]));
    let text = s.refusal();
    assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
}

#[test]
fn a_refused_plugin_is_not_asked_for_again_until_a_newer_report_names_it() {
    let s = Setup::new(1, 1.0);
    // No report: the plugin is tried once.
    let first = s.reserve();
    s.pool.forget_plugin(&peer(1), &s.plugin, first.revision());
    assert!(s.refusal().ends_with("refused the task: plugin not loaded"));
    let other: PluginId = "0123456789abcdef0123456789abcdef/y@1.0.0".parse().unwrap();
    let request = PlacementRequest {
        plugin: &other,
        ..s.request()
    };
    drop(s.pool.reserve(&request, &s.view()).expect("another plugin"));

    s.pool.set_report(&peer(1), report(1, 0, &[PLUGIN]));
    let second = s.reserve();
    // The answer to an attempt that was placed by an older report.
    s.pool.set_report(&peer(1), report(1, 0, &[PLUGIN]));
    s.pool.forget_plugin(&peer(1), &s.plugin, second.revision());
    drop(s.reserve());
}

#[tokio::test(start_paused = true)]
async fn an_old_report_keeps_the_hardware_and_nothing_else() {
    let s = Setup::new(1, 1.0);
    let mut big = report(16, 16, &[]);
    big.memory_bytes = 64 * GIB;
    s.pool.set_report(&peer(1), big);
    assert!(s.refusal().ends_with("plugin not loaded"));
    // A record of a source changes nothing about a worker that described
    // itself.
    let keep = || s.pool.upsert(worker(1, 2.0));
    keep();
    let live = || s.pool.live(Duration::MAX)[0].clone();
    assert_eq!((live().cpu_cores, live().memory_bytes), (16.0, 64 * GIB));
    assert_eq!(live().load, 1.0);

    tokio::time::advance(crate::worker::REPORT_MAX_AGE).await;
    keep();
    s.pool.set_report_status(&peer(1), ReportStatus::Failed);
    assert_eq!((live().cpu_cores, live().memory_bytes), (16.0, 64 * GIB));
    assert_eq!(live().load, 0.0, "who runs what is not known any more");
    assert_eq!(s.best(), peer(1), "nor is which plugins there are");

    // The worker itself says that it gives none any more.
    s.pool
        .set_report_status(&peer(1), ReportStatus::Unsupported);
    assert_eq!(live().cpu_cores, 2.0, "back to what the source says");
}

#[test]
fn this_node_is_a_candidate_like_the_others() {
    let mut s = Setup::new(1, 1.0);
    let me = node(worker(200, 2.0));
    let local_view = |s: &Setup, me: &NodeCapabilities| {
        s.pool
            .reserve(
                &s.request(),
                &PlacementView {
                    ttl: TTL,
                    reputation: &s.reputation,
                    local: Some((peer(200), me)),
                    remote: true,
                },
            )
            .map(|(choice, _)| choice.peer_id)
    };
    // It does not have the plugin.
    s.pool.set_report(&peer(1), report(1, 0, &[]));
    let err = local_view(&s, &me).unwrap_err().to_string();
    assert!(err.contains("this node: plugin not loaded; w1"), "{err}");
    s.resources.memory_bytes = 9 * GIB;
    let err = local_view(&s, &me).unwrap_err().to_string();
    assert!(
        err.contains("this node: plugin not loaded, 8.0 GiB memory, 9.0 GiB asked"),
        "{err}"
    );
}

#[test]
fn a_custom_resource_is_a_requirement() {
    let mut s = Setup::new(2, 4.0);
    s.pool.upsert(WorkerInfo {
        cost: 9.0,
        custom: [("scanner".to_owned(), 1.0)].into(),
        ..worker(3, 4.0)
    });
    s.resources.custom.insert("scanner".into(), 1.0);
    assert_eq!(s.best(), peer(3), "the only node that has one");
    s.resources.custom.insert("scanner".into(), 2.0);
    let text = s.refusal();
    assert!(text.contains("1 scanner, 2 asked"), "{text}");
    assert!(text.contains("0 scanner, 2 asked"), "{text}");
}

#[test]
fn a_preference_orders_the_nodes_that_can_run_the_task_and_nothing_else() {
    let mut s = Setup::new(2, 1.0);
    let far = WorkerInfo {
        rtt_ms: 150,
        cost: 5.0,
        ..worker(3, 1.0)
    };
    s.pool.upsert(far.clone());
    assert_ne!(s.best(), peer(3));
    s.prefer = vec![peer(3)];
    assert_eq!(s.best(), peer(3), "it wins over a better score");
    // The order counts, and an unknown node in it does no harm.
    s.prefer = vec![peer(9), peer(2), peer(3)];
    assert_eq!(s.best(), peer(2));
    s.prefer = vec![peer(3), peer(2)];

    // A free slot goes first.
    let full = s.reserve();
    assert_eq!(full.peer(), peer(3));
    assert_eq!(s.best(), peer(2));
    drop(full);

    // Replicas and the nodes after an excluded one follow it too.
    let (chosen, _) = s.pool.reserve_many(2, &s.request(), &s.view());
    let order: Vec<PeerId> = chosen.iter().map(|(c, _)| c.peer_id).collect();
    assert_eq!(order, [peer(3), peer(2)]);
    drop(chosen);
    s.exclude.insert(peer(3));
    assert_eq!(s.best(), peer(2));
    s.exclude.clear();

    // It makes no node eligible.
    s.resources.memory_bytes = 4 * GIB;
    s.pool.upsert(WorkerInfo {
        memory_bytes: GIB,
        ..far
    });
    assert_eq!(s.best(), peer(2));
}

#[test]
fn a_node_that_reports_another_component_is_left_out() {
    let mut s = Setup::new(3, 4.0);
    let with = |digest: u8| {
        let mut r = report(4, 0, &[PLUGIN]);
        r.plugins[0].digest = [digest; 32];
        r
    };
    s.pool.set_report(&peer(1), with(1));
    s.pool.set_report(&peer(2), with(2));
    s.component = Some([2; 32]);
    let (chosen, refusal) = s.pool.reserve_many(3, &s.request(), &s.view());
    let mut peers: Vec<PeerId> = chosen.iter().map(|(c, _)| c.peer_id).collect();
    assert_eq!(peers.remove(0), peer(2));
    assert_eq!(peers, [peer(3)], "it gave no report, so it is asked");
    assert!(
        refusal.to_string().contains("another component"),
        "{refusal}"
    );
    drop(chosen);
    s.component = None;
    assert_eq!(s.pool.candidates(&s.request(), &s.view()).len(), 3);
}
