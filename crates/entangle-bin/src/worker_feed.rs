//! Keeps the scheduler's [`WorkerPool`] filled with the peers this node can
//! give work to.
//!
//! A pool entry expires after the dispatcher's worker TTL (60 s), so an entry
//! stays only while something puts it back. No event does that for a peer
//! that does not change: the mDNS library reports a record once, and a
//! tailnet discovery round may take longer than the TTL. The [`WorkerFeed`]
//! therefore remembers what each source last reported and puts all of it back
//! at least every [`REFRESH_INTERVAL`].
//!
//! # Sources
//!
//! | Source | Entry |
//! |---|---|
//! | mDNS sightings that advertise hardware and can be dialled | the advertised hardware, 5 ms |
//! | peers found on the tailnet | the default entry, 20 ms |
//! | `[scheduler] peers` | the default entry, 50 ms |
//!
//! The first source in this order that knows a peer describes it. Its name
//! comes from the peer store if one is set there. The round
//! trip is an estimate that the RTT prober replaces with its measurement.
//!
//! The default entry (`default_worker`) is one core and no memory, GPU or
//! NPU, because nothing told this node what the peer has. Tasks that state
//! no resources, or at most one core, can be placed on such a peer; a task
//! that needs memory or an accelerator cannot, and the refusal says that the
//! hardware is not known. Once the peer has given a capability report
//! ([`entangle_scheduler::report_poll`]), the pool describes it by that
//! report and none of these entries, also after the peer was gone from all
//! sources for a while.
//!
//! # Trust
//!
//! A sighting proves nothing, and neither does an address in `config.toml`.
//! Only peers that may run work ([`PeerStore::may_execute`]) enter the pool.
//! Trust is read on every refresh: a peer paired since the last one enters,
//! and one that lost its trust is removed, with what it said about itself.
//! The pool's own allowlist
//! ([`WorkerPool::with_allowlist`]) covers the time in between.
//!
//! A sighting without a key and a mesh port is ignored: the peer has no open
//! endpoint, so the `local` link has no route to it, and a task placed on it
//! could only fail. Otherwise reachability is not checked here. A configured
//! peer that is switched off stays in the pool, and a task placed on it fails
//! over to another worker, if there is one, when the connection fails.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_local::{Discovery, PeerSeen};
use entangle_mesh_tailscale::TailscalePeer;
use entangle_peers::PeerStore;
use entangle_scheduler::{PeerDirectory, WorkerInfo, WorkerPool};
use entangle_types::peer_id::PeerId;
use parking_lot::Mutex;
use tokio::sync::broadcast;

/// The longest time between two refreshes. A peer that is paired after it was
/// found gets work after at most this time. It is far below the 60 s worker
/// TTL, so late refreshes let no entry expire.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(3);

/// How long discovery events are collected before the sightings are read, so
/// that a burst of mDNS traffic costs one update and not one per packet.
const EVENT_SETTLE: Duration = Duration::from_millis(50);

/// Estimated round trips by source, used until the prober measured one.
const LAN_RTT_MS: u32 = 5;
const TAILNET_RTT_MS: u32 = 20;
const CONFIGURED_RTT_MS: u32 = 50;

/// Feeds the worker pool; see the module docs.
pub struct WorkerFeed {
    pool: WorkerPool,
    store: PeerStore,
    local_peer: PeerId,
    sources: Mutex<Sources>,
}

/// The entry of a peer, and where its hardware comes from.
enum Described {
    /// The peer's mDNS record.
    Advertised(WorkerInfo),
    /// Nowhere: [`default_worker`].
    Assumed(WorkerInfo),
}

/// What each source last reported.
#[derive(Default)]
struct Sources {
    lan: Vec<PeerSeen>,
    tailnet: Vec<TailscalePeer>,
    configured: PeerDirectory,
    /// The peers the last refresh put into the pool.
    fed: HashSet<PeerId>,
}

impl WorkerFeed {
    /// A feed for `pool` with no source yet, gated by `store`.
    pub fn new(pool: WorkerPool, store: PeerStore, local_peer: PeerId) -> Self {
        Self {
            pool,
            store,
            local_peer,
            sources: Mutex::default(),
        }
    }

    /// The peers of `[scheduler] peers`. The directory is read on every
    /// refresh.
    pub fn set_configured(&self, directory: PeerDirectory) {
        self.update(|s| s.configured = directory);
    }

    /// What mDNS currently sights. Peers that may not run work are ignored,
    /// so the caller may leave them out.
    pub fn set_lan(&self, sightings: Vec<PeerSeen>) {
        self.update(|s| s.lan = sightings);
    }

    /// The candidates of the last tailnet discovery round, trusted or not;
    /// none while the tailnet is not active.
    pub fn set_tailnet(&self, candidates: Vec<TailscalePeer>) {
        self.update(|s| s.tailnet = candidates);
    }

    /// Put every known peer that may run work back into the pool, and take
    /// out what this feed put there and is gone or not trusted any more.
    pub fn refresh(&self) {
        self.update(|_| {});
    }

    fn update(&self, change: impl FnOnce(&mut Sources)) {
        let mut sources = self.sources.lock();
        change(&mut sources);
        let names: HashMap<PeerId, String> = self
            .store
            .list()
            .into_iter()
            .filter(|p| p.trust.may_execute() && p.peer_id != self.local_peer)
            .map(|p| (p.peer_id, p.display_name))
            .collect();
        let workers = Self::workers(&names, &sources);
        for gone in sources.fed.iter().filter(|p| !workers.contains_key(p)) {
            self.pool.remove(gone);
        }
        self.pool.forget_reports(|p| names.contains_key(p));
        sources.fed = workers
            .into_iter()
            .filter_map(|(peer, entry)| {
                let fed = match entry {
                    Described::Advertised(info) => self.pool.upsert(info),
                    Described::Assumed(info) => self.pool.upsert_unknown(info),
                };
                fed.then_some(peer)
            })
            .collect();
    }

    /// The entries the sources give now for the peers in `names`.
    fn workers(names: &HashMap<PeerId, String>, sources: &Sources) -> HashMap<PeerId, Described> {
        let mut workers = HashMap::new();
        let assumed = |peer, name: &str, rtt| Described::Assumed(default_worker(peer, name, rtt));
        // The source that knows least first: the later ones replace it.
        for peer in sources.configured.peers() {
            if let Some(name) = names.get(&peer) {
                workers.insert(peer, assumed(peer, name, CONFIGURED_RTT_MS));
            }
        }
        for candidate in &sources.tailnet {
            let peer = candidate.peer_id;
            if let Some(name) = names.get(&peer) {
                let name = if name.is_empty() {
                    &candidate.magic_dns
                } else {
                    name
                };
                workers.insert(peer, assumed(peer, name, TAILNET_RTT_MS));
            }
        }
        for seen in &sources.lan {
            if let Some(name) = names.get(&seen.peer_id) {
                if let Some(info) = worker_info_of_dialable(seen, name) {
                    workers.insert(seen.peer_id, Described::Advertised(info));
                }
            }
        }
        workers
    }

    /// Refresh every `every` ([`REFRESH_INTERVAL`] in the daemon), and
    /// whenever `lan` reports a change. Runs until it is aborted.
    pub async fn run(self: Arc<Self>, lan: Option<LanSource>, every: Duration) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut events = lan.as_ref().map(|l| l.discovery.subscribe());
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                open = next_change(&mut events) => {
                    if !open {
                        // The discovery handle is gone: only the timer is left.
                        events = None;
                    }
                }
            }
            match &lan {
                Some(lan) => {
                    // Only paired peers matter below, and anybody on the LAN
                    // can announce any number of others.
                    let peers = self.store.list().into_iter();
                    let paired = peers.map(|p| p.peer_id).collect();
                    let sightings = lan.discovery.sightings_of(&paired);
                    lan.publish(&sightings, &self.store, self.local_peer).await;
                    self.set_lan(sightings);
                }
                None => self.refresh(),
            }
        }
    }
}

/// Wait for a discovery event, then collect the ones that follow at once.
/// `false` when the channel is closed. Never ends without a channel.
async fn next_change<T: Clone>(events: &mut Option<broadcast::Receiver<T>>) -> bool {
    use broadcast::error::{RecvError, TryRecvError};
    let Some(events) = events else {
        return std::future::pending().await;
    };
    // An event only says that something changed: the caller reads all
    // sightings. Events that were dropped (`Lagged`) lose nothing.
    if matches!(events.recv().await, Err(RecvError::Closed)) {
        return false;
    }
    tokio::time::sleep(EVENT_SETTLE).await;
    while matches!(events.try_recv(), Ok(_) | Err(TryRecvError::Lagged(_))) {}
    true
}

/// mDNS discovery, and what else follows its sightings.
pub struct LanSource {
    /// The running discovery.
    pub discovery: Arc<Discovery>,
    /// The `local` link's address book, kept in step with the sightings.
    pub routes: Option<PeerDirectory>,
    /// Where the number of sightings is published.
    pub registry: entangle_observability::Registry,
}

impl LanSource {
    /// `sightings` are those of the peers in `store`.
    async fn publish(&self, sightings: &[PeerSeen], store: &PeerStore, local_peer: PeerId) {
        if let Some(routes) = &self.routes {
            crate::mesh::resync_sightings(routes, sightings, store, local_peer);
        }
        self.registry.set_gauge(
            entangle_observability::catalog::names::MESH_PEERS,
            "Mesh peers by state (trusted, observer and revoked come from the peer store, sighted from mDNS)",
            &[("state", "sighted")],
            self.discovery.peer_count().await as f64,
        );
    }
}

/// The entry of a peer whose hardware is unknown; see the module docs.
fn default_worker(peer_id: PeerId, display_name: &str, rtt_ms: u32) -> WorkerInfo {
    WorkerInfo {
        peer_id,
        display_name: display_name.to_owned(),
        cpu_cores: 1.0,
        memory_bytes: 0,
        gpu: None,
        npu: None,
        network_bandwidth_bps: 0,
        rtt_ms,
        load: 0.0,
        cost: 1.0,
        custom: Default::default(),
    }
}

/// [`worker_info_from_sighting`], or `None` also when the sighting gives no
/// address and key to dial.
pub(crate) fn worker_info_of_dialable(p: &PeerSeen, name: &str) -> Option<WorkerInfo> {
    crate::mesh::sighting_route(p)?;
    worker_info_from_sighting(p, name)
}

/// Convert an mDNS sighting into a [`WorkerInfo`], or `None` when it
/// advertises no hardware, or numbers that make no sense. `name` is the one in
/// the peer store.
fn worker_info_from_sighting(p: &PeerSeen, name: &str) -> Option<WorkerInfo> {
    let hw = p.hardware.as_ref()?;
    let name = if name.is_empty() {
        &p.display_name
    } else {
        name
    };
    let info = WorkerInfo {
        rtt_ms: LAN_RTT_MS,
        ..crate::capabilities::describe(p.peer_id, name, hw)
    };
    info.validate().is_ok().then_some(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_mesh_iroh::IrohPeer;
    use entangle_mesh_local::HardwareAdvert;
    use entangle_peers::{TrustLevel, TrustedPeer};

    /// The dispatcher's worker TTL.
    const TTL: Duration = Duration::from_secs(60);

    fn key(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    fn id(seed: u8) -> PeerId {
        PeerId::from_public_key_bytes(&key(seed))
    }

    fn pair(store: &PeerStore, seed: u8, trust: TrustLevel) {
        let mut peer = TrustedPeer::new(id(seed), hex::encode(key(seed)), format!("peer-{seed}"));
        peer.trust = trust;
        store.add(peer).unwrap();
    }

    fn sighting(seed: u8, cpu_cores: f32) -> PeerSeen {
        PeerSeen {
            peer_id: id(seed),
            display_name: "desk".into(),
            addresses: vec!["10.0.0.9".parse().unwrap()],
            port: 41641,
            version: "0".into(),
            hardware: Some(HardwareAdvert {
                cpu_cores,
                memory_bytes: 1 << 30,
                gpu_backend: None,
                gpu_vram_bytes: 0,
                network_bandwidth_bps: 0,
                npu_vendor: Some("apple".into()),
            }),
            public_key: Some(key(seed)),
            mesh_port: Some(41641),
            last_seen: std::time::SystemTime::now(),
        }
    }

    fn candidate(seed: u8) -> TailscalePeer {
        TailscalePeer::new(key(seed), "100.64.0.9:7002".parse().unwrap())
    }

    fn directory(seeds: &[u8]) -> PeerDirectory {
        let directory = PeerDirectory::new();
        for seed in seeds {
            directory.insert(IrohPeer::new(key(*seed), "127.0.0.1:4001".parse().unwrap()));
        }
        directory
    }

    /// The local node is peer 200.
    fn feed(store: &PeerStore) -> (WorkerPool, Arc<WorkerFeed>) {
        let pool = WorkerPool::new();
        let feed = WorkerFeed::new(pool.clone(), store.clone(), id(200));
        (pool, Arc::new(feed))
    }

    fn ids(pool: &WorkerPool, ttl: Duration) -> HashSet<PeerId> {
        pool.live(ttl).into_iter().map(|w| w.peer_id).collect()
    }

    /// Each source reports its peer once and then never again. The pool must
    /// still offer all of them after the TTL has passed, more than once.
    #[tokio::test]
    async fn peers_that_do_not_change_outlive_the_ttl() {
        let ttl = Duration::from_millis(600);
        let store = PeerStore::new();
        for seed in 1..=3 {
            pair(&store, seed, TrustLevel::Trusted);
        }
        let (pool, feed) = feed(&store);
        feed.set_lan(vec![sighting(1, 8.0)]);
        feed.set_tailnet(vec![candidate(2)]);
        feed.set_configured(directory(&[3]));
        let all = HashSet::from([id(1), id(2), id(3)]);
        assert_eq!(ids(&pool, ttl), all);

        let task = tokio::spawn(feed.run(None, ttl / 12));
        tokio::time::sleep(ttl * 2 + ttl / 2).await;
        assert_eq!(ids(&pool, ttl), all);
        task.abort();
    }

    #[test]
    fn the_daemon_refreshes_three_times_per_ttl() {
        let kernel = entangle_runtime::Kernel::new(
            entangle_runtime::KernelConfig::default(),
            entangle_signing::Keyring::new(),
        )
        .unwrap();
        let dispatcher =
            entangle_scheduler::Dispatcher::new(WorkerPool::new(), Arc::new(kernel), id(200));
        assert_eq!(dispatcher.worker_ttl, TTL);
        assert!(REFRESH_INTERVAL * 3 <= dispatcher.worker_ttl);
    }

    #[test]
    fn only_trusted_peers_are_fed_whatever_reports_them() {
        let store = PeerStore::new();
        pair(&store, 1, TrustLevel::Trusted);
        pair(&store, 2, TrustLevel::Observer);
        pair(&store, 3, TrustLevel::Revoked);
        pair(&store, 200, TrustLevel::Trusted);
        // Peer 4 is not paired; 200 is this node.
        let seeds = [1, 2, 3, 4, 200];
        type Report = fn(&WorkerFeed, &[u8]);
        let sources: [Report; 3] = [
            |f, s| f.set_lan(s.iter().map(|s| sighting(*s, 8.0)).collect()),
            |f, s| f.set_tailnet(s.iter().map(|s| candidate(*s)).collect()),
            |f, s| f.set_configured(directory(s)),
        ];
        for report in sources {
            let (pool, feed) = feed(&store);
            report(&feed, &seeds);
            assert_eq!(ids(&pool, TTL), HashSet::from([id(1)]));
        }
    }

    #[test]
    fn a_change_of_trust_counts_from_the_next_refresh() {
        let store = PeerStore::new();
        let (pool, feed) = feed(&store);
        feed.set_configured(directory(&[1, 2]));
        assert!(pool.is_empty(), "nobody is paired");

        pair(&store, 1, TrustLevel::Trusted);
        pair(&store, 2, TrustLevel::Trusted);
        feed.refresh();
        assert_eq!(ids(&pool, TTL), HashSet::from([id(1), id(2)]));

        store.revoke(&id(1)).unwrap();
        pair(&store, 2, TrustLevel::Observer);
        feed.refresh();
        assert!(pool.is_empty(), "removed, not only hidden");
    }

    #[test]
    fn a_peer_stays_while_one_source_still_knows_it() {
        let store = PeerStore::new();
        pair(&store, 1, TrustLevel::Trusted);
        let (pool, feed) = feed(&store);
        let entry = || {
            let live = pool.live(TTL);
            live.first().map(|w| (w.cpu_cores, w.rtt_ms))
        };
        feed.set_configured(directory(&[1]));
        assert_eq!(entry(), Some((1.0, CONFIGURED_RTT_MS)));
        assert_eq!(pool.live(TTL)[0].display_name, "peer-1");
        feed.set_tailnet(vec![candidate(1)]);
        assert_eq!(entry(), Some((1.0, TAILNET_RTT_MS)));
        feed.set_lan(vec![sighting(1, 8.0)]);
        assert_eq!(entry(), Some((8.0, LAN_RTT_MS)), "the advertised hardware");
        // The record says "desk".
        assert_eq!(pool.live(TTL)[0].display_name, "peer-1");
        feed.refresh();
        assert_eq!(entry(), Some((8.0, LAN_RTT_MS)));

        // An advert with impossible numbers is no description.
        feed.set_lan(vec![sighting(1, f32::NAN)]);
        assert_eq!(entry(), Some((1.0, TAILNET_RTT_MS)));
        feed.set_tailnet(vec![]);
        assert_eq!(entry(), Some((1.0, CONFIGURED_RTT_MS)));
        feed.set_configured(PeerDirectory::new());
        assert!(pool.is_empty(), "no source knows it any more");
    }

    /// A peer whose endpoint is closed still announces its hardware.
    #[test]
    fn a_sighting_that_cannot_be_dialled_is_no_worker() {
        let store = PeerStore::new();
        pair(&store, 1, TrustLevel::Trusted);
        let (pool, feed) = feed(&store);
        let closed = PeerSeen {
            public_key: None,
            mesh_port: None,
            ..sighting(1, 8.0)
        };
        feed.set_lan(vec![closed.clone()]);
        assert!(pool.is_empty());

        // Another source that has a route describes the peer instead.
        feed.set_configured(directory(&[1]));
        assert_eq!(pool.live(TTL)[0].rtt_ms, CONFIGURED_RTT_MS);
        feed.set_lan(vec![sighting(1, 8.0)]);
        assert_eq!(pool.live(TTL)[0].rtt_ms, LAN_RTT_MS);
        feed.set_lan(vec![closed]);
        assert_eq!(pool.live(TTL)[0].rtt_ms, CONFIGURED_RTT_MS);
    }

    /// Anybody on the LAN can announce peers: only those that are paired
    /// cost the feed anything. Needs an interface with multicast, like
    /// `tests/lan_dispatch.rs`.
    #[tokio::test]
    async fn sightings_of_strangers_are_only_counted() {
        use entangle_mesh_local::{DiscoveryConfig, LocalPeer};
        use entangle_observability::catalog::names::MESH_PEERS;

        let discovery = |seed: u8| {
            let hardware = sighting(seed, 8.0).hardware;
            Discovery::new(DiscoveryConfig {
                local: LocalPeer {
                    peer_id: id(seed),
                    display_name: format!("peer-{seed}"),
                    port: 0,
                    version: "0".into(),
                    hardware,
                },
                announce_interval_secs: 30,
                channel_capacity: 16,
            })
            .unwrap()
            .with_service_type("_ent-t-feed._udp.local.")
            .unwrap()
        };
        async fn until(what: &str, mut done: impl FnMut() -> bool) {
            let start = std::time::Instant::now();
            while !done() {
                assert!(start.elapsed() < Duration::from_secs(60), "{what}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        let store = PeerStore::new();
        let (pool, feed) = feed(&store);
        let routes = PeerDirectory::new();
        let registry = entangle_observability::Registry::new();
        let browser = Arc::new(discovery(200));
        browser.spawn_browser().unwrap();
        let lan = LanSource {
            discovery: Arc::clone(&browser),
            routes: Some(routes.clone()),
            registry: registry.clone(),
        };
        let task = tokio::spawn(Arc::clone(&feed).run(Some(lan), Duration::from_millis(100)));
        let announcer =
            discovery(1).with_bound_transport(key(1), vec!["0.0.0.0:41641".parse().unwrap()]);
        announcer.start_announcing().unwrap();

        until("the sighting is counted", || {
            registry.value(MESH_PEERS, &[("state", "sighted")]) == Some(1.0)
        })
        .await;
        assert!(feed.sources.lock().lan.is_empty(), "not copied");
        assert!(pool.is_empty() && routes.is_empty());

        pair(&store, 1, TrustLevel::Trusted);
        until("the paired peer is fed", || !pool.is_empty()).await;
        assert_eq!(routes.peers(), [id(1)]);
        assert_eq!(pool.live(TTL)[0].cpu_cores, 8.0);
        task.abort();
        announcer.shutdown().ok();
        browser.shutdown().ok();
    }

    /// The peer described itself. No mDNS traffic changes that, also not a
    /// record that ends and comes back with other hardware. When its trust
    /// ends, what it said is forgotten.
    #[test]
    fn a_report_outlives_the_record_that_ends() {
        let store = PeerStore::new();
        pair(&store, 1, TrustLevel::Trusted);
        let (pool, feed) = feed(&store);
        let cores = || pool.live(TTL).first().map(|w| w.cpu_cores);
        let report = || entangle_scheduler::WorkerReport {
            v: entangle_scheduler::report::REPORT_VERSION,
            cpu_cores: 8.0,
            memory_bytes: 1 << 34,
            gpu: None,
            npu: None,
            custom: vec![],
            cost: 1.0,
            task_slots: 8,
            running_tasks: 0,
            free_stream_slots: 0,
            plugins: vec![],
            plugins_omitted: 0,
        };
        feed.set_lan(vec![sighting(1, 4.0)]);
        assert_eq!(cores(), Some(4.0));
        pool.set_report(&id(1), report());
        assert_eq!(cores(), Some(8.0));
        for _ in 0..2 {
            feed.set_lan(vec![]);
            assert_eq!(cores(), None);
            feed.set_lan(vec![sighting(1, 64.0)]);
            assert_eq!(cores(), Some(8.0));
        }

        // Also when the record ends first and the trust after it.
        for record_first in [false, true] {
            if record_first {
                feed.set_lan(vec![]);
            }
            pair(&store, 1, TrustLevel::Observer);
            feed.refresh();
            pair(&store, 1, TrustLevel::Trusted);
            feed.set_lan(vec![sighting(1, 64.0)]);
            assert_eq!(cores(), Some(64.0), "{record_first}");
            let snapshot = pool.snapshot(TTL);
            assert!(snapshot[&id(1)].report.is_none());
            pool.set_report(&id(1), report());
        }
    }

    #[test]
    fn entries_of_others_are_left_alone() {
        let store = PeerStore::new();
        pair(&store, 1, TrustLevel::Trusted);
        let (pool, feed) = feed(&store);
        pool.upsert(default_worker(id(5), "other", 1));
        feed.set_tailnet(vec![candidate(1)]);
        feed.set_tailnet(vec![]);
        assert_eq!(ids(&pool, TTL), HashSet::from([id(5)]));
    }

    /// A sighting's advertised NPU reaches the worker pool (spec §7.2), and
    /// a measured RTT replaces the LAN constant (§7.3).
    #[test]
    fn a_sighting_carries_its_npu_and_the_pool_its_measured_rtt() {
        let mut seen = sighting(0x33, 8.0);
        let info = worker_info_from_sighting(&seen, "").expect("hardware advertised");
        assert_eq!(info.npu.as_ref().map(|n| n.vendor.as_str()), Some("apple"));
        assert_eq!(info.rtt_ms, 5);
        if let Some(hw) = seen.hardware.as_mut() {
            hw.npu_vendor = None;
        }
        assert!(worker_info_from_sighting(&seen, "").unwrap().npu.is_none());

        let pool = WorkerPool::new();
        pool.upsert(info.clone());
        pool.set_measured_rtt(&info.peer_id, Duration::from_millis(37));
        pool.upsert(info);
        assert_eq!(pool.live(Duration::MAX)[0].rtt_ms, 37);
    }

    /// Events wake the feed, a burst counts as one change, and a closed
    /// channel leaves the timer.
    #[tokio::test]
    async fn discovery_events_are_collected() {
        let (tx, rx) = broadcast::channel(4);
        let mut events = Some(rx);
        for i in 0..20 {
            tx.send(i).unwrap();
        }
        assert!(next_change(&mut events).await);
        let quiet = tokio::time::timeout(EVENT_SETTLE * 2, next_change(&mut events)).await;
        assert!(quiet.is_err(), "the burst was one change");
        drop(tx);
        assert!(!next_change(&mut events).await);
        events = None;
        let never = tokio::time::timeout(EVENT_SETTLE, next_change(&mut events)).await;
        assert!(never.is_err());
    }
}
