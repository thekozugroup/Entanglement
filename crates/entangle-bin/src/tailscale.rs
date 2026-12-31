//! Daemon wiring for the `mesh.tailscale` transport (spec §6.1.1).
//!
//! Off unless `[mesh.tailscale] enabled = true` **and** `[mesh] transports`
//! contains `"tailscale"`. When on, the daemon starts the identity-bound TCP
//! listener, the liveness poller, a discovery task that re-enumerates
//! tailnet peers every 60 s while the tailnet is active, and earlier when the
//! nodes that are online change, and serves the
//! scheduler protocols on the listener — `entangle/scheduler/1` and
//! `entangle/stream/1`, selected per connection
//! ([`entangle_scheduler::serve_tailscale`]) — with the same task and stream
//! servers (and so the same peer-store allowlist) as the iroh endpoint.
//! Outbound, the tailnet is one of the transports the dispatcher's router
//! picks from per peer (see `crate::mesh`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_tailscale::{
    AclMode, LivenessHandle, LivenessSnapshot, MeshTailscale, MeshTailscaleConfig, PeerAllowlist,
    TailscaleStatus,
};
use entangle_peers::PeerStore;
use entangle_scheduler::{RemoteTaskServer, StreamServer};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use tokio::sync::watch;

use crate::config::MeshConfig;
use crate::worker_feed::WorkerFeed;

/// `true` when the daemon should run the `mesh.tailscale` transport.
///
/// Logs a warning when `[mesh.tailscale] enabled = true` but `[mesh]
/// transports` does not list `"tailscale"`: the operator asked for the
/// transport, yet it stays off (the daemon calls this once at startup).
pub fn enabled(mesh: &MeshConfig) -> bool {
    let listed = mesh.transports.iter().any(|t| t == "tailscale");
    if mesh.tailscale.enabled && !listed {
        tracing::warn!(
            transports = ?mesh.transports,
            "[mesh.tailscale] enabled = true, but [mesh] transports does not list \"tailscale\": \
             the transport stays off (add it to transports, or set enabled = false)"
        );
    }
    mesh.tailscale.enabled && listed
}

/// The peer store as the transport's allowlist: who may connect (fails
/// closed; observers are allowed, revoked peers are not) and, for
/// `trust-tailnet`, who is revoked. Who may run work
/// is decided by the scheduler's gate ([`crate::remote::PeerStoreAllowlist`]).
#[derive(Clone)]
pub struct StoreAllowlist(PeerStore);

impl std::fmt::Debug for StoreAllowlist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreAllowlist")
            .field("trusted_peers", &self.0.trusted_count())
            .finish()
    }
}

impl PeerAllowlist for StoreAllowlist {
    fn is_allowed(&self, peer: &PeerId) -> bool {
        self.0.may_connect(peer)
    }

    fn is_revoked(&self, peer: &PeerId) -> bool {
        self.0.is_revoked(peer)
    }
}

/// Running tailscale transport pieces.
pub struct TailscaleRuntime {
    /// The transport.
    pub transport: MeshTailscale,
    /// Liveness poller (dropping it stops polling).
    pub liveness: LivenessHandle,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Each closed when the task in the same place in `tasks` ends.
    running: [watch::Receiver<()>; 2],
}

impl TailscaleRuntime {
    /// Resolves when the accept loop, the discovery loop or the liveness
    /// poller has ended: after [`TailscaleRuntime::shutdown`], or through a
    /// fault. A tailnet that goes down ends none of them.
    pub fn ended(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let [mut serve, mut discover] = self.running.clone();
        let liveness = self.liveness.ended();
        async move {
            // Nothing is ever sent, so a change is the end.
            tokio::select! {
                _ = serve.changed() => {}
                _ = discover.changed() => {}
                () = liveness => {}
            }
        }
    }

    /// Stop everything.
    pub async fn shutdown(&self) {
        self.liveness.shutdown();
        self.transport.shutdown().await;
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Translate daemon config into the transport config.
pub fn build_config(mesh: &MeshConfig, store: PeerStore) -> anyhow::Result<MeshTailscaleConfig> {
    let acl_mode: AclMode = mesh
        .tailscale
        .acl_mode
        .parse()
        .map_err(|e: String| anyhow::anyhow!("[mesh.tailscale] {e}"))?;
    let defaults = MeshTailscaleConfig::default();
    Ok(MeshTailscaleConfig {
        tailscale_cli: mesh.tailscale.tailscale_cli.clone(),
        acl_mode,
        allowlist: Some(Arc::new(StoreAllowlist(store))),
        port: mesh.tailscale.port,
        bind_ip: mesh.tailscale.bind_ip.unwrap_or(defaults.bind_ip),
        // The scheduler's frames: one maximum task input plus envelope, the
        // same ceiling the iroh endpoint applies.
        max_frame_bytes: entangle_mesh_iroh::MAX_FRAME_BYTES,
        ..defaults
    })
}

/// How often discovery re-enumerates the tailnet while it is active.
pub const DISCOVERY_INTERVAL: Duration = Duration::from_secs(60);

/// The least time between two rounds of which the second was started because
/// the set of online nodes changed: a node that keeps going up and down must
/// not have the whole tailnet probed at every poll.
const CHANGE_GAP: Duration = Duration::from_secs(10);

/// How many rounds follow each other at the distance of [`CHANGE_GAP`] when an
/// online node came or a peer went missing, while some node does not answer.
/// The tailnet reports a node as online before packets reach it, and does not
/// report at all that `entangled` starts on it, so one round is not enough. They
/// span about one regular interval.
const EARLY_ROUNDS: u32 = 6;

/// The discovery task: a round every `every`, on each liveness change, and
/// when the set of online tailnet nodes changes (at the earliest
/// 10 s after the last round began), while the tailnet is active. A round that
/// finds a change and leaves a node unanswered is repeated soon, at most
/// six times in a row.
/// Whenever it is not active the candidate set is cleared, so no peer stays
/// reachable via a tailnet that is down (spec §6.1.1 degradation); the next
/// active round re-enumerates. Returns when the liveness poller goes away.
///
/// A node on which Entanglement starts later is found by the next periodic
/// round: its start is not visible in the tailnet's status.
pub async fn run_discovery(
    t: MeshTailscale,
    state: watch::Receiver<LivenessSnapshot>,
    status: watch::Receiver<Option<Arc<TailscaleStatus>>>,
    every: Duration,
    workers: Option<Arc<WorkerFeed>>,
) {
    run_discovery_with_gap(t, state, status, every, CHANGE_GAP, workers).await;
}

/// The online nodes of `status` and their addresses: what a round probes.
fn online_nodes(status: &TailscaleStatus) -> BTreeSet<(String, Vec<IpAddr>)> {
    status
        .online_peers()
        .map(|n| (n.dns_name.clone(), n.ips.clone()))
        .collect()
}

/// Returns once `status` lists other online nodes than `probed`.
async fn online_nodes_changed(
    status: &mut watch::Receiver<Option<Arc<TailscaleStatus>>>,
    probed: &BTreeSet<(String, Vec<IpAddr>)>,
) {
    loop {
        let now = status.borrow_and_update().as_deref().map(online_nodes);
        if now.is_some_and(|now| now != *probed) {
            return;
        }
        if status.changed().await.is_err() {
            // No more polls. The liveness channel closes as well, which ends
            // the task.
            std::future::pending::<()>().await;
        }
    }
}

async fn run_discovery_with_gap(
    t: MeshTailscale,
    mut state: watch::Receiver<LivenessSnapshot>,
    mut status: watch::Receiver<Option<Arc<TailscaleStatus>>>,
    every: Duration,
    gap: Duration,
    workers: Option<Arc<WorkerFeed>>,
) {
    let mut nodes = BTreeSet::new();
    let mut peers = BTreeSet::new();
    let mut early = 0;
    loop {
        let mut wait = every;
        let mut probed = BTreeSet::new();
        let mut not_before = tokio::time::Instant::now();
        let active = state.borrow().is_active();
        if active {
            let snapshot = status.borrow().clone();
            if let Some(st) = snapshot {
                probed = online_nodes(&st);
                not_before += gap;
                let found = t.discover(&st).await;
                tracing::debug!(candidates = found.len(), "mesh.tailscale discovery round");
                let answered: BTreeSet<_> = found.iter().map(|p| p.peer_id).collect();
                if probed != nodes || !peers.is_subset(&answered) {
                    early = EARLY_ROUNDS;
                }
                if early > 0 && found.len() < probed.len() {
                    early -= 1;
                    wait = gap.min(every);
                }
                nodes.clone_from(&probed);
                peers = answered;
                if let Some(w) = &workers {
                    w.set_tailnet(found);
                }
            }
        } else {
            nodes.clear();
            peers.clear();
            let dropped = t.clear_candidates();
            if let Some(w) = &workers {
                w.set_tailnet(Vec::new());
            }
            if dropped > 0 {
                tracing::info!(
                    dropped,
                    "mesh.tailscale: tailnet not active, tailnet peers marked unreachable"
                );
            }
        }
        let changed = async {
            online_nodes_changed(&mut status, &probed).await;
            tokio::time::sleep_until(not_before).await;
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            r = state.changed() => if r.is_err() { return },
            () = changed, if active => {}
        }
    }
}

/// Keep `entangle_mesh_tailscale_state{state}` equal to the liveness poller's
/// confirmed state: a one-hot gauge over `active` / `stopped` /
/// `uninstalled` / `unknown` (`unknown` until the first poll completes).
///
/// Call it only when the transport runs, so the gauge exists exactly when the
/// transport does. Returns when the poller (the channel's sender) goes away.
pub fn spawn_state_metrics(
    registry: entangle_observability::Registry,
    mut state: watch::Receiver<LivenessSnapshot>,
) -> tokio::task::JoinHandle<()> {
    let publish = move |snap: &LivenessSnapshot, registry: &entangle_observability::Registry| {
        let label = snap.state.as_ref().map_or("unknown", |s| s.label());
        entangle_observability::catalog::tailscale_state(registry, label);
    };
    publish(&state.borrow(), &registry);
    tokio::spawn(async move {
        while state.changed().await.is_ok() {
            let snap = state.borrow_and_update().clone();
            publish(&snap, &registry);
        }
    })
}

/// The boot-time version check (spec §11 #17): refuse to enable the
/// transport on a `tailscale` older than
/// [`entangle_mesh_tailscale::MIN_SUPPORTED_VERSION`] (`ENTANGLE-E0891`).
///
/// Both versions that can be read are held to the floor: the CLI's
/// (`tailscale version`) and tailscaled's (`Version` in `status --json`,
/// whose output the transport trusts). When the CLI is there but cannot say
/// its version, tailscaled's stands in; with neither the transport is
/// refused (`ENTANGLE-E0893`) rather than started unchecked
/// ([`entangle_mesh_tailscale::check_versions`]). A CLI that does not exist
/// at all does not block the start — the liveness poller then reports the
/// tailnet as `uninstalled` (or `stopped`, when tailscaled's socket exists),
/// and there is no status JSON to trust — but it is logged. Returns the
/// version when one was read.
pub async fn check_version(
    mesh: &MeshConfig,
) -> anyhow::Result<Option<entangle_mesh_tailscale::TailscaleVersion>> {
    let source =
        entangle_mesh_tailscale::CliStatusSource::new(if mesh.tailscale.tailscale_cli.is_empty() {
            "tailscale"
        } else {
            mesh.tailscale.tailscale_cli.as_str()
        });
    let cli = match source.fetch_version().await {
        Ok(v) => Ok(v),
        Err(entangle_mesh_tailscale::MeshTailscaleError::NotInstalled) => {
            tracing::warn!(
                cli = source.cli(),
                minimum = %entangle_mesh_tailscale::MIN_SUPPORTED_VERSION,
                "mesh.tailscale: the tailscale CLI was not found; its version is checked again \
                 at every liveness transition"
            );
            return Ok(None);
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                cli = source.cli(),
                "mesh.tailscale: could not read the CLI's version; checking tailscaled's"
            );
            Err(e.to_string())
        }
    };
    // tailscaled may be down at boot: then only the CLI's version is known.
    let daemon = source
        .fetch_status()
        .await
        .ok()
        .and_then(|s| s.parsed_version());
    let v = entangle_mesh_tailscale::check_versions(cli, daemon)?;
    tracing::info!(
        tailscale_version = %v,
        tailscaled_version = ?daemon.map(|d| d.to_string()),
        cli = source.cli(),
        "mesh.tailscale: host tailscale version"
    );
    Ok(Some(v))
}

/// Run `task`, with a receiver that is closed when it ends.
fn watched(
    task: impl std::future::Future<Output = ()> + Send + 'static,
) -> (tokio::task::JoinHandle<()>, watch::Receiver<()>) {
    let (running, ended) = watch::channel(());
    let handle = tokio::spawn(async move {
        let _running = running;
        task.await;
    });
    (handle, ended)
}

/// Start the transport, serving loop, liveness poller and discovery task.
///
/// Refuses (before binding anything) when the host `tailscale` is older
/// than the supported minimum ([`check_version`]).
///
/// `tasks` / `streams` are served on the listener (pass the instances the
/// iroh endpoint serves, so in-flight tables and limits are shared); with
/// neither, a connection is closed after its protocol selection.
pub async fn start(
    mesh: &MeshConfig,
    identity: &IdentityKeyPair,
    store: PeerStore,
    tasks: Option<Arc<RemoteTaskServer>>,
    streams: Option<Arc<StreamServer>>,
    workers: Option<Arc<WorkerFeed>>,
) -> anyhow::Result<TailscaleRuntime> {
    let cfg = build_config(mesh, store)?;
    check_version(mesh).await?;
    let liveness = cfg.spawn_liveness();
    let transport = MeshTailscale::start(identity, cfg).await?;
    tracing::info!(
        peer_id = %transport.local_peer_id(),
        addr = %transport.local_addr(),
        "mesh.tailscale transport listening",
    );
    Ok(run(transport, liveness, tasks, streams, workers))
}

/// Start the loops of a transport that listens.
fn run(
    transport: MeshTailscale,
    liveness: LivenessHandle,
    tasks: Option<Arc<RemoteTaskServer>>,
    streams: Option<Arc<StreamServer>>,
    workers: Option<Arc<WorkerFeed>>,
) -> TailscaleRuntime {
    let (serve, serving) = watched(entangle_scheduler::serve_tailscale(
        transport.clone(),
        tasks,
        streams,
    ));
    let (discover, discovering) = watched(run_discovery(
        transport.clone(),
        liveness.state(),
        liveness.status(),
        DISCOVERY_INTERVAL,
        workers,
    ));
    TailscaleRuntime {
        transport,
        liveness,
        tasks: vec![serve, discover],
        running: [serving, discovering],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn logs_of(f: impl FnOnce()) -> String {
        let cap = Captured::default();
        let w = cap.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(sub, f);
        let bytes = cap.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    fn mesh(toml_text: &str) -> MeshConfig {
        toml::from_str::<crate::config::Config>(toml_text)
            .unwrap()
            .mesh
    }

    #[test]
    fn enabled_but_not_in_transports_is_inert_and_says_so() {
        let m = mesh("[mesh]\ntransports = [\"local\"]\n[mesh.tailscale]\nenabled = true\n");
        let text = logs_of(|| assert!(!enabled(&m)));
        assert!(text.contains("WARN"), "{text}");
        assert!(text.contains("transports"), "{text}");

        // Fully on, or fully off: nothing to warn about.
        let on = mesh("[mesh]\ntransports = [\"tailscale\"]\n[mesh.tailscale]\nenabled = true\n");
        assert!(logs_of(|| assert!(enabled(&on))).is_empty());
        let off = mesh("[mesh]\ntransports = [\"tailscale\"]\n");
        assert!(logs_of(|| assert!(!enabled(&off))).is_empty());
    }
}

#[cfg(all(test, unix))]
#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;

#[cfg(all(test, unix))]
mod version_tests {
    use super::fake_exe::write_executable;
    use super::*;

    fn fake_cli(dir: &std::path::Path, version: &str) -> String {
        let path = dir.join(format!("tailscale-{version}"));
        write_executable(
            &path,
            format!("#!/bin/sh\ncase \"$1\" in version) echo {version} ;; *) exit 1 ;; esac\n"),
        );
        path.display().to_string()
    }

    fn mesh_with(cli: String) -> MeshConfig {
        let mut cfg = crate::config::Config::default();
        cfg.mesh.transports = vec!["tailscale".into()];
        cfg.mesh.tailscale.enabled = true;
        cfg.mesh.tailscale.tailscale_cli = cli;
        cfg.mesh.tailscale.port = 0;
        cfg.mesh
    }

    /// Spec §11 #17: the daemon refuses to enable `mesh.tailscale` on a
    /// tailscale older than 1.62.0, before binding its listener.
    #[tokio::test]
    async fn boot_refuses_a_tailscale_below_the_floor() {
        let dir = tempfile::tempdir().unwrap();
        let old = mesh_with(fake_cli(dir.path(), "1.58.2"));
        let err = start(
            &old,
            &IdentityKeyPair::generate(),
            PeerStore::new(),
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("an old tailscale is refused");
        let text = format!("{err:#}");
        assert!(
            text.contains("ENTANGLE-E0891") && text.contains("1.58.2"),
            "{text}"
        );

        let new = mesh_with(fake_cli(dir.path(), "1.62.0"));
        assert_eq!(
            check_version(&new).await.unwrap(),
            Some(entangle_mesh_tailscale::TailscaleVersion::new(1, 62, 0))
        );
        // Missing CLI: not a refusal (the poller reports `uninstalled`).
        let missing = mesh_with("/nonexistent/tailscale".into());
        assert_eq!(check_version(&missing).await.unwrap(), None);
    }

    /// A CLI whose `version` fails; `status --json` prints `status`, or
    /// fails too when it is `None`.
    fn mute_cli(dir: &std::path::Path, name: &str, status: Option<&str>) -> String {
        let path = dir.join(name);
        let status_arm = match status {
            Some(json) => format!("status) echo '{json}' ;;"),
            None => "status) exit 1 ;;".to_owned(),
        };
        write_executable(
            &path,
            format!(
                "#!/bin/sh\ncase \"$1\" in version) echo 'unknown command' >&2; exit 1 ;; \
                 {status_arm} *) exit 1 ;; esac\n"
            ),
        );
        path.display().to_string()
    }

    /// The floor does not fail open: when `tailscale version` cannot say its
    /// version, tailscaled's (`status --json` `Version`) is checked instead,
    /// and with neither the transport is refused; a tailscaled below the
    /// floor is refused even when the CLI is new enough.
    #[tokio::test]
    async fn boot_does_not_start_on_an_unknown_or_old_tailscaled() {
        let dir = tempfile::tempdir().unwrap();
        let running = |v: &str| format!("{{\"Version\":\"{v}\",\"BackendState\":\"Running\"}}");

        let old = mesh_with(mute_cli(dir.path(), "old", Some(&running("1.50.0-t1"))));
        let text = format!("{:#}", check_version(&old).await.unwrap_err());
        assert!(
            text.contains("ENTANGLE-E0891") && text.contains("1.50.0"),
            "{text}"
        );

        let unknown = mesh_with(mute_cli(dir.path(), "unknown", None));
        let text = format!("{:#}", check_version(&unknown).await.unwrap_err());
        assert!(
            text.contains("ENTANGLE-E0893") && text.contains("1.62.0"),
            "{text}"
        );

        let new = mesh_with(mute_cli(dir.path(), "new", Some(&running("1.76.1-t1"))));
        assert_eq!(
            check_version(&new).await.unwrap(),
            Some(entangle_mesh_tailscale::TailscaleVersion::new(1, 76, 1))
        );

        // A new CLI in front of an old tailscaled.
        let path = dir.path().join("split");
        write_executable(
            &path,
            format!(
                "#!/bin/sh\ncase \"$1\" in version) echo 1.76.1 ;; status) echo '{}' ;; \
                 *) exit 1 ;; esac\n",
                running("1.50.0")
            ),
        );
        let split = mesh_with(path.display().to_string());
        let text = format!("{:#}", check_version(&split).await.unwrap_err());
        assert!(
            text.contains("ENTANGLE-E0891") && text.contains("1.50.0"),
            "{text}"
        );
    }
}

/// What the transport asks the peer store in each `acl-mode`.
#[cfg(test)]
mod admission_tests {
    use super::*;
    use entangle_peers::TrustedPeer;

    #[test]
    fn the_transport_learns_who_is_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        let mesh = MeshConfig::default();
        let list = build_config(&mesh, store.clone())
            .unwrap()
            .allowlist
            .unwrap();
        let peer = |seed: u8| PeerId::from_public_key_bytes(&[seed; 32]);
        for seed in [1, 2] {
            let key = hex::encode([seed; 32]);
            store
                .add(TrustedPeer::new(peer(seed), key, "node".into()))
                .unwrap();
        }
        store.revoke(&peer(2)).unwrap();
        // (allowed, revoked) for a trusted, a revoked and an unknown peer.
        let ask = |seed| (list.is_allowed(&peer(seed)), list.is_revoked(&peer(seed)));
        assert_eq!(
            [ask(1), ask(2), ask(3)],
            [(true, false), (false, true), (false, false)]
        );
        // An entry whose key is damaged still names the peer, also after a
        // change of another entry.
        let file = std::fs::read_to_string(&path).unwrap();
        let key = hex::encode([2; 32]);
        assert!(file.contains(&key));
        std::fs::write(&path, file.replace(&key, &key[1..])).unwrap();
        assert_eq!([ask(1), ask(2)], [(true, false), (false, true)]);
        let renamed = TrustedPeer::new(peer(1), hex::encode([1; 32]), "renamed".into());
        store.add(renamed).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("renamed"));
        assert_eq!([ask(1), ask(2)], [(true, false), (false, true)]);
        // A file that cannot be used could name any of them.
        std::fs::write(&path, "[[peer]\nnot toml").unwrap();
        assert_eq!([ask(1), ask(2), ask(3)], [(false, true); 3]);
    }
}

/// The loops of the transport and what the daemon learns about their end.
#[cfg(test)]
mod ended_tests {
    use super::*;
    use crate::mesh_tailnet::TailnetSlots;
    use entangle_mesh_tailscale::{
        spawn_liveness, LivenessConfig, Observation, StatusSource, TailnetState, TokioClock,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A tailnet that can be taken down.
    #[derive(Default)]
    struct Tailnet {
        down: AtomicBool,
    }

    #[async_trait::async_trait]
    impl StatusSource for Tailnet {
        async fn observe(&self) -> Observation {
            Observation {
                state: if self.down.load(Ordering::Relaxed) {
                    TailnetState::Stopped {
                        reason: "NeedsLogin".into(),
                    }
                } else {
                    TailnetState::Active
                },
                status: None,
            }
        }
    }

    async fn running(tailnet: Arc<Tailnet>) -> (TailnetSlots, Arc<TailscaleRuntime>) {
        let cfg = MeshTailscaleConfig {
            acl_mode: AclMode::TrustTailnet,
            bind_ip: [127, 0, 0, 1].into(),
            port: 0,
            ..MeshTailscaleConfig::default()
        };
        let transport = MeshTailscale::start(&IdentityKeyPair::generate(), cfg)
            .await
            .unwrap();
        let liveness = spawn_liveness(
            tailnet,
            Arc::new(TokioClock::default()),
            LivenessConfig {
                poll_interval: Duration::from_millis(10),
                grace: Duration::ZERO,
                ..LivenessConfig::default()
            },
        );
        let runtime = Arc::new(run(transport, liveness, None, None, None));
        let slots = TailnetSlots::default();
        slots.set_runtime(Arc::clone(&runtime));
        (slots, runtime)
    }

    const LONG: Duration = Duration::from_secs(30);

    #[tokio::test]
    async fn the_end_of_each_loop_is_noticed() {
        type End = fn(&TailscaleRuntime);
        let ends: [(&str, End); 3] = [
            ("accept loop", |r| r.tasks[0].abort()),
            ("discovery loop", |r| r.tasks[1].abort()),
            ("liveness poller", |r| r.liveness.shutdown()),
        ];
        for (name, end) in ends {
            let (slots, runtime) = running(Arc::default()).await;
            let ended = slots.ended();
            tokio::pin!(ended);
            let early = tokio::time::timeout(Duration::from_millis(100), &mut ended).await;
            assert!(early.is_err(), "{name}: nothing has ended yet");
            end(&runtime);
            let noticed = tokio::time::timeout(LONG, ended).await;
            assert!(noticed.is_ok(), "{name}");
            slots.shutdown().await;
        }

        // The accept loop returns by itself when its listener is closed.
        let (slots, runtime) = running(Arc::default()).await;
        runtime.transport.shutdown().await;
        let noticed = tokio::time::timeout(LONG, slots.ended()).await;
        assert!(noticed.is_ok(), "a loop that returns");
    }

    #[tokio::test]
    async fn a_tailnet_that_goes_down_ends_no_loop() {
        let tailnet = Arc::new(Tailnet::default());
        let (slots, runtime) = running(Arc::clone(&tailnet)).await;
        let ended = slots.ended();
        tokio::pin!(ended);
        let mut state = runtime.liveness.state();
        let around = async {
            for down in [false, true, false] {
                tailnet.down.store(down, Ordering::Relaxed);
                state.wait_for(|s| s.is_active() != down).await.unwrap();
            }
            // Time for the loops to react.
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        tokio::select! {
            () = &mut ended => panic!("no loop has ended"),
            r = tokio::time::timeout(LONG, around) => r.expect("the poller sees the changes"),
        }
        slots.shutdown().await;
        assert!(tokio::time::timeout(LONG, ended).await.is_ok());
    }

    /// Before the transport runs there is nothing that could end.
    #[tokio::test]
    async fn a_transport_that_does_not_start_has_not_ended() {
        let slots = TailnetSlots::default();
        let early = tokio::time::timeout(Duration::from_millis(100), slots.ended()).await;
        assert!(early.is_err());
        let ended = slots.ended();
        drop(slots);
        let early = tokio::time::timeout(Duration::from_millis(100), ended).await;
        assert!(early.is_err(), "nobody can start it any more");
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use entangle_mesh_tailscale::{AddressPolicy, TailnetState};
    #[cfg(target_os = "linux")]
    use entangle_scheduler::WorkerPool;

    #[cfg(target_os = "linux")]
    async fn eventually(mut f: impl FnMut() -> bool) -> bool {
        for _ in 0..60 {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    #[cfg(target_os = "linux")]
    fn snapshot(state: TailnetState, n: u64) -> LivenessSnapshot {
        LivenessSnapshot {
            state: Some(state),
            since: None,
            transitions: n,
        }
    }

    // Needs a second loopback address (127.0.0.3): Linux routes all of 127/8
    // to `lo`; other systems configure only 127.0.0.1 by default.

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn leaving_active_forgets_every_tailnet_candidate() {
        let id_b = IdentityKeyPair::generate();
        let lo = |last: u8| std::net::IpAddr::from([127, 0, 0, last]);
        let cfg = |ip, port| MeshTailscaleConfig {
            acl_mode: AclMode::TrustTailnet,
            bind_ip: ip,
            port,
            address_policy: AddressPolicy::Any,
            ..MeshTailscaleConfig::default()
        };
        // B on 127.0.0.1:P; A probes port P (it listens on 127.0.0.3:P).
        let b = MeshTailscale::start(&id_b, cfg(lo(1), 0)).await.unwrap();
        let port = b.local_addr().port();
        let a = MeshTailscale::start(&IdentityKeyPair::generate(), cfg(lo(3), port))
            .await
            .unwrap();
        let json = r#"{"BackendState":"Running","Self":{"Online":true},
          "Peer":{"b":{"Online":true,"DNSName":"b.t.ts.net.","TailscaleIPs":["127.0.0.1"]}}}"#;
        let st = Arc::new(TailscaleStatus::parse(json).unwrap());

        let (state_tx, state_rx) = watch::channel(snapshot(TailnetState::Active, 1));
        let (_status_tx, status_rx) = watch::channel(Some(st));
        // B is trusted, so the discovery round also makes it a worker.
        let store = PeerStore::new();
        let key = id_b.public();
        store
            .add(entangle_peers::TrustedPeer::new(
                b.local_peer_id(),
                hex::encode(key.as_bytes()),
                "b".into(),
            ))
            .unwrap();
        let pool = WorkerPool::new();
        let feed = Arc::new(WorkerFeed::new(pool.clone(), store, a.local_peer_id()));
        let task = tokio::spawn(run_discovery(
            a.clone(),
            state_rx,
            status_rx,
            Duration::from_secs(3600),
            Some(feed),
        ));
        assert!(
            eventually(|| a.candidates().len() == 1).await,
            "B discovered"
        );
        assert!(eventually(|| pool.len() == 1).await, "B is a worker");

        // `tailscale logout`: liveness confirms `stopped`.
        let stopped = TailnetState::Stopped {
            reason: "NeedsLogin".into(),
        };
        state_tx.send(snapshot(stopped, 2)).unwrap();
        assert!(
            eventually(|| a.candidates().is_empty()).await,
            "peers reachable only via mesh.tailscale must be marked unreachable: {:?}",
            a.candidates()
        );
        assert!(eventually(|| pool.is_empty()).await, "no worker is left");
        task.abort();
    }

    /// A node that comes online is probed when the poller reports it, not at
    /// the next periodic round (here an hour away), and is forgotten the same
    /// way when it goes offline.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_change_of_the_online_nodes_starts_a_round() {
        let lo = |last: u8| std::net::IpAddr::from([127, 0, 0, last]);
        let cfg = |ip, port| MeshTailscaleConfig {
            acl_mode: AclMode::TrustTailnet,
            bind_ip: ip,
            port,
            address_policy: AddressPolicy::Any,
            ..MeshTailscaleConfig::default()
        };
        // B on 127.0.0.1:P; A probes port P (it listens on 127.0.0.3:P).
        let b = MeshTailscale::start(&IdentityKeyPair::generate(), cfg(lo(1), 0))
            .await
            .unwrap();
        let port = b.local_addr().port();
        let a = MeshTailscale::start(&IdentityKeyPair::generate(), cfg(lo(3), port))
            .await
            .unwrap();
        let status = |online: bool| {
            let json = format!(
                r#"{{"BackendState":"Running","Self":{{"Online":true}},"Peer":{{"b":{{
                    "Online":{online},"DNSName":"b.t.ts.net.","TailscaleIPs":["127.0.0.1"]}}}}}}"#
            );
            Some(Arc::new(TailscaleStatus::parse(&json).unwrap()))
        };

        let (_state_tx, state_rx) = watch::channel(snapshot(TailnetState::Active, 1));
        let (status_tx, status_rx) = watch::channel(status(false));
        let task = tokio::spawn(run_discovery_with_gap(
            a.clone(),
            state_rx,
            status_rx,
            Duration::from_secs(3600),
            Duration::from_millis(50),
            None,
        ));
        status_tx.send(status(true)).unwrap();
        assert!(
            eventually(|| a.candidates().len() == 1).await,
            "B came online"
        );
        status_tx.send(status(false)).unwrap();
        assert!(
            eventually(|| a.candidates().is_empty()).await,
            "B went offline"
        );
        task.abort();
    }

    /// A node whose daemon does not answer the first round is asked again soon,
    /// not at the next periodic round (here an hour away).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_node_that_does_not_answer_yet_is_asked_again() {
        let lo = |last: u8| std::net::IpAddr::from([127, 0, 0, last]);
        let cfg = |ip, port| MeshTailscaleConfig {
            acl_mode: AclMode::TrustTailnet,
            bind_ip: ip,
            port,
            address_policy: AddressPolicy::Any,
            ..MeshTailscaleConfig::default()
        };
        // Something else holds B's port and hangs up on the first probe.
        let other = tokio::net::TcpListener::bind((lo(1), 0)).await.unwrap();
        let port = other.local_addr().unwrap().port();
        let a = MeshTailscale::start(&IdentityKeyPair::generate(), cfg(lo(3), port))
            .await
            .unwrap();
        let json = r#"{"BackendState":"Running","Self":{"Online":true},
          "Peer":{"b":{"Online":true,"DNSName":"b.t.ts.net.","TailscaleIPs":["127.0.0.1"]}}}"#;
        let st = Arc::new(TailscaleStatus::parse(json).unwrap());
        let (_state_tx, state_rx) = watch::channel(snapshot(TailnetState::Active, 1));
        let (_status_tx, status_rx) = watch::channel(Some(st));
        let task = tokio::spawn(run_discovery_with_gap(
            a.clone(),
            state_rx,
            status_rx,
            Duration::from_secs(3600),
            Duration::from_secs(2),
            None,
        ));
        drop(other.accept().await.unwrap());
        drop(other);
        let _b = MeshTailscale::start(&IdentityKeyPair::generate(), cfg(lo(1), port))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(60), async {
            while a.candidates().is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("B is found although the first round had no answer");
        task.abort();
    }

    /// A status in which only an offline node differs is no change; another
    /// address of an online node is one.
    #[tokio::test(start_paused = true)]
    async fn only_another_set_of_online_nodes_is_a_change() {
        let status = |ip: &str, offline: &str| {
            let json = format!(
                r#"{{"BackendState":"Running","Peer":{{
                    "a":{{"Online":true,"DNSName":"a.ts.net.","TailscaleIPs":["{ip}"]}},
                    "b":{{"Online":false,"DNSName":"{offline}.ts.net.",
                          "TailscaleIPs":["100.64.0.9"]}}}}}}"#
            );
            Some(Arc::new(TailscaleStatus::parse(&json).unwrap()))
        };
        let first = status("100.64.0.1", "b");
        let probed = online_nodes(first.as_deref().unwrap());
        assert_eq!(probed.len(), 1);
        let (tx, mut rx) = watch::channel(first);
        tx.send(status("100.64.0.1", "c")).unwrap();
        tokio::time::timeout(
            Duration::from_secs(60),
            online_nodes_changed(&mut rx, &probed),
        )
        .await
        .expect_err("the same online nodes");
        tx.send(status("100.64.0.2", "c")).unwrap();
        tokio::time::timeout(
            Duration::from_secs(60),
            online_nodes_changed(&mut rx, &probed),
        )
        .await
        .expect("a node has another address");
    }
}
