//! `entangled` — the Entanglement daemon binary.
//!
//! Phase-1: foreground-only process. Manages the runtime kernel and serves a
//! Unix-domain-socket JSON-RPC 2.0 interface for the CLI and operators.

use anyhow::Context;
use clap::{Parser, Subcommand};
use entangle_bin::compute_config::TrustedExecutors;
use entangle_bin::reputation_file::{self, ReputationFile};
use entangle_bin::status::{version_line, STATUS_TIMEOUT};
use entangle_bin::worker_feed::{self, LanSource, WorkerFeed};
use entangle_bin::{
    capabilities, config,
    maintenance::MaintenanceLoop,
    ownership::{restrict_state_dir, DaemonLock},
    remote, server,
    state::DaemonState,
};
use entangle_broker::BrokerPolicy;
use entangle_mesh_iroh::MeshTransport;
use entangle_mesh_local::{DiscoveryConfig, HardwareAdvert, LocalPeer};
use entangle_peers::PeerStore;
use entangle_runtime::{Kernel, KeyringSource};
use entangle_scheduler::{
    Dispatcher, NodeCapabilities, Offer, PeerDirectory, RemoteDispatch, ReportPoller, WorkerInfo,
};
use entangle_signing::IdentityKeyPair;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// ── CLI definition ────────────────────────────────────────────────────────────

/// The Entanglement daemon — manages plugins and serves operator RPC.
#[derive(Parser, Debug)]
#[command(name = "entangled", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Start the daemon (Phase 1: always foreground).
    Run(RunArgs),
    /// Connect to a running daemon and print its status.
    Status(StatusArgs),
}

#[derive(Parser, Debug)]
struct RunArgs {
    /// Do not daemonize; run in the foreground (Phase-1 default and only mode).
    #[arg(long, default_value_t = true)]
    foreground: bool,

    /// Override the Unix-domain-socket path.
    #[arg(long)]
    socket: Option<PathBuf>,
}

#[derive(Parser, Debug)]
struct StatusArgs {
    /// Socket path of the running daemon.
    #[arg(long)]
    socket: Option<PathBuf>,
}

// ── entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Run(args) => run(args).await,
        Command::Status(args) => status(args).await,
    }
}

// ── `run` subcommand ──────────────────────────────────────────────────────────

#[cfg(not(unix))]
async fn run(_args: RunArgs) -> anyhow::Result<()> {
    anyhow::bail!("entangled requires Unix in Phase 1; WSL2 is supported on Windows.")
}

#[cfg(unix)]
async fn run(args: RunArgs) -> anyhow::Result<()> {
    let socket_path = match args.socket {
        Some(path) => path,
        None => config::default_socket_path().context("resolving default socket path")?,
    };
    config::check_socket_path(&socket_path)?;
    let config_dir = config::default_config_dir().context("resolving config directory")?;
    let config_path = config_dir.join("config.toml");
    let keyring_path = config_dir.join("keyring.toml");
    let revocations_path =
        config_dir.join(entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE);

    // ── 0. Own the socket and the state directory ─────────────────────────────
    // Before anything is read or changed, so that a second daemon ends here
    // (ENTANGLE-E0868) and leaves the first one alone. Leaked: the locks must
    // outlast every task of this process, and the kernel releases them when
    // the process ends.
    let socket_lock: &DaemonLock = Box::leak(Box::new(DaemonLock::for_socket(&socket_path).await?));
    let home_lock: Option<&DaemonLock> = match config::default_socket_path() {
        Ok(default_socket) => Box::leak(Box::new(
            DaemonLock::for_home(&default_socket, socket_lock).await?,
        ))
        .as_ref(),
        Err(_) => None,
    };
    for lock in [Some(socket_lock), home_lock].into_iter().flatten() {
        // Only the message of a second daemon needs it, so a failure is no
        // reason to stop.
        let _ = lock.announce(&socket_path);
    }

    // ── 1. Config, then tracing ──────────────────────────────────────────────
    // The config is read first because `[telemetry.otlp]` decides which
    // layers the global subscriber gets.
    let cfg = config::load_config(&config_path)
        .with_context(|| format!("loading config from {}", config_path.display()))?;
    cfg.validate()
        .with_context(|| format!("checking {}", config_path.display()))?;
    let compute = cfg
        .compute
        .policy()
        .with_context(|| format!("loading config from {}", config_path.display()))?;
    let otel_cfg = cfg
        .telemetry
        .otel_config()
        .context("[telemetry.otlp] is invalid")?;
    cfg.native.check()?;
    // The buffers behind `entangle logs` / `entangle trace task` exist from
    // the first log line on, and are fed whether or not OTLP export is on.
    let log_hub = entangle_observability::logs::LogHub::new(
        cfg.logs
            .log_config()
            .map_err(anyhow::Error::msg)
            .context("[logs] is invalid")?,
    );
    let trace_store =
        entangle_observability::traces::TraceStore::new(cfg.telemetry.trace_store.trace_config());
    let otel_exporter = entangle_observability::init_daemon(
        "info,tokio=warn,wasmtime=warn",
        otel_cfg.as_ref(),
        &log_hub,
        &trace_store,
    )
    .context("starting the OTLP trace exporter")?;
    // Fault isolation (spec §2.1): from here on a panic outside a contained
    // plugin call logs one `ENTANGLE-E0787` line and exits with status 70
    // (`EXIT_CORE_FAULT`) so the service manager restarts the daemon.
    entangle_core::fault::install_panic_hook();
    let registry = entangle_observability::Registry::new();
    if let Some(exporter) = &otel_exporter {
        exporter.attach_metrics(&registry);
        tracing::info!(
            endpoint = %cfg.telemetry.otlp.endpoint,
            "exporting traces over OTLP/HTTP"
        );
    }

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        socket = %socket_path.display(),
        pid = std::process::id(),
        "entangled starting",
    );
    if !config_path.exists() {
        tracing::info!(path = %config_path.display(), "no config file; using the defaults");
    }
    if let Some(note) = restrict_state_dir(&config_dir)
        .with_context(|| format!("checking the mode of {}", config_dir.display()))?
    {
        tracing::warn!("{note}");
    }

    if cfg
        .runtime
        .inference
        .adapter()
        .context("[runtime.inference] is invalid")?
        .is_some()
    {
        tracing::warn!(
            "[runtime.inference] is enabled, but this version does not offer the models to peers yet"
        );
    }

    // A ceiling edited in the file takes effect now: audited like any other
    // change of it (spec §9.4.1).
    entangle_bin::audit_trail::daemon_started(&config_dir, cfg.security.max_tier_allowed);

    // ── 2. Load keyring ───────────────────────────────────────────────────────
    // Read here only to refuse a damaged file at start: the keyring, or the
    // set of revoked publishers. The kernel gets the paths and reads both
    // files again for each plugin or metric load, so `entangle keyring add`
    // and `remove` need no restart.
    let keyring = KeyringSource::file(&keyring_path, &revocations_path);
    let publishers = keyring
        .load()
        .context("loading the publisher keyring")?
        .entries()
        .count();
    tracing::debug!(publishers, "publisher keyring read");

    // ── 2b. Identity keypair ──────────────────────────────────────────────────
    let identity_path = config_dir.join("identity.key");
    let identity = ensure_identity(&identity_path)
        .with_context(|| format!("loading/creating identity from {}", identity_path.display()))?;

    // ── 2c. Peer store + startup policy ──────────────────────────────────────
    let peer_store =
        PeerStore::open(config_dir.join("peers.toml")).context("opening peer store")?;

    // Refuse to start in multi-node mode with an empty peer allowlist
    // (ENTANGLE-E0050, spec §11 #16) — before any mesh transport activates.
    let startup_policy = BrokerPolicy::new(
        cfg.security.max_tier_allowed,
        cfg.mesh.multi_node,
        &peer_store,
    );
    startup_policy
        .check_startup()
        .context("startup policy check failed (spec §11 #16)")?;

    // ── 3. Build kernel ───────────────────────────────────────────────────────
    let mut kernel_cfg = config::kernel_config(&cfg, &config_dir);
    // Tries a group in a child process, once. This daemon owns its state
    // directory by now, so the groups of a dead one can be removed.
    kernel_cfg.native.groups = entangle_runtime::os_sandbox::cgroup::discover();
    if cfg.security.allow_unsandboxed_native {
        tracing::warn!(
            "[security] allow_unsandboxed_native = true: native plugins run with less isolation \
             than they need, or WITHOUT an OS sandbox, where this host cannot do better"
        );
    }
    let kernel = Arc::new(
        Kernel::new(kernel_cfg, keyring)
            .context("initializing runtime kernel")?
            .with_metrics(registry.clone()),
    );

    // Before anything is loaded or served.
    kernel
        .apply_revocations()
        .await
        .context("applying the revoked publishers")?;

    // ── 3b. Worker pool + Dispatcher ─────────────────────────────────────────
    let (worker_pool, outbound) = remote::outbound(&peer_store);
    let local_peer_id =
        entangle_types::peer_id::PeerId::from_public_key_bytes(identity.public().as_bytes());

    // Inbound: one task server and one stream server, shared by every
    // transport that serves the scheduler protocols, gated on the peer
    // store (see `remote::PeerStoreAllowlist`) and then on capability tokens
    // (`[trust] require_capability_tokens`, the local revocation set).
    let iroh_on = remote::scheduler_transport_enabled(&cfg.mesh.transports);
    let local_on = cfg.mesh.transports.iter().any(|t| t == "local");
    let tailscale_on = entangle_bin::tailscale::enabled(&cfg.mesh);
    // This node as a place for tasks: told to peers, checked when they send a
    // task, and a candidate for the tasks that start here.
    let hardware = detect_hardware();
    let this_node = WorkerInfo {
        cost: cfg.scheduler.cost,
        custom: compute.custom,
        ..capabilities::describe(local_peer_id, "this node", &hardware)
    };
    let servers =
        if iroh_on || local_on || tailscale_on {
            let revocations = Arc::new(entangle_peers::RevocationStore::at(
                config_dir.join(entangle_peers::REVOCATIONS_FILE),
            ));
            let gate = remote::capability_gate(
                &identity,
                cfg.trust.require_capability_tokens,
                revocations,
                &peer_store,
                Some(registry.clone()),
            )?;
            let servers = entangle_bin::mesh::scheduler_servers(
                kernel.clone(),
                peer_store.clone(),
                identity.clone(),
                Some(registry.clone()),
                gate,
            );
            Some(servers.with_offer(
                Offer::new(this_node.clone()).refusing_metrics(compute.refused_metrics),
            ))
        } else {
            None
        };
    let mut node =
        NodeCapabilities::new(kernel.clone(), this_node).with_task_slots(cfg.scheduler.task_slots);
    if let Some(servers) = &servers {
        node = node.with_streams(Arc::clone(&servers.streams));
    }
    let node = Arc::new(node);
    let servers = servers.map(|s| s.with_capabilities(Arc::clone(&node)));

    // The daemon's long-lived core tasks: any one ending while the daemon
    // runs (returning or panicking) is a fault and exits with status 70
    // rather than leaving a half-working daemon (spec §2.1).
    let mut supervisor = entangle_core::fault::Supervisor::new();

    // What the pool learns about other nodes, from every source below.
    let worker_feed = Arc::new(WorkerFeed::new(
        worker_pool.clone(),
        peer_store.clone(),
        local_peer_id,
    ));

    // Outbound: a router picking a transport per peer (spec §6.1). It exists
    // whenever a transport is configured; each link is added when its
    // transport runs, which may be later (see `entangle_bin::mesh_iroh`).
    let iroh_directory =
        iroh_on.then(|| remote::directory_from_config(&cfg.scheduler, &peer_store, local_peer_id));
    let local_sightings = local_on.then(PeerDirectory::new);
    if let Some(directory) = &iroh_directory {
        worker_feed.set_configured(directory.clone());
    }
    let route_policy = cfg
        .mesh
        .route_policy()
        .context("[mesh] preferred / [mesh.overrides]")?;
    let router = entangle_bin::mesh::build_router(
        local_peer_id,
        entangle_bin::mesh::RouterInputs {
            policy: route_policy,
            metrics: Some(registry.clone()),
            await_links: servers.is_some(),
            ..outbound
        },
    )
    .map(Arc::new);

    // ── 3a'. Plugin state (spec §2.1): reload what was loaded before the
    // daemon stopped, through the normal load path. Before the transports
    // start: a peer that asks meanwhile finds no endpoint and may go to another
    // worker. If it heard that a plugin is missing, it would leave this node
    // out for that plugin for up to a minute, and the task would fail if no
    // other node has it.
    let plugin_state = Arc::new(entangle_bin::plugin_state::PluginStateStore::new(
        config_dir.join(entangle_bin::plugin_state::STATE_FILE),
    ));
    tracing::info!(
        "loading the plugins that were loaded before; the mesh transports and the RPC socket \
         open after that"
    );
    entangle_bin::plugin_state::restore(&kernel, &plugin_state, Some(&registry)).await;

    // ── 3b'. The transports ──────────────────────────────────────────────────
    // Started before the shared state, so `diag/mesh` can see them. They all
    // serve the same task and stream servers.
    let mut iroh_endpoint = entangle_bin::mesh_iroh::Slot::default();
    let mut tailscale = entangle_bin::mesh_tailnet::TailnetSlots::default();
    if let (Some(router), Some(servers)) = (&router, &servers) {
        if iroh_on || local_on {
            let mut server =
                entangle_bin::mesh_iroh::IrohServer::new(entangle_bin::mesh_iroh::IrohSetup {
                    iroh: iroh_on,
                    scheduler: cfg.scheduler.clone(),
                    identity: identity.clone(),
                    store: peer_store.clone(),
                    servers: servers.clone(),
                    router: Arc::clone(router),
                    book: iroh_directory.clone(),
                    sightings: local_sightings.clone(),
                });
            iroh_endpoint = server.endpoint();
            server.update().await;
            supervisor.watch("scheduler-server", tokio::spawn(server.run()));
        }
        if tailscale_on {
            tracing::info!("starting mesh.tailscale; the start waits for the tailscale program");
            tailscale =
                entangle_bin::mesh_tailnet::start(entangle_bin::mesh_tailnet::TailnetSetup {
                    mesh: cfg.mesh.clone(),
                    identity: identity.clone(),
                    store: peer_store.clone(),
                    servers: servers.clone(),
                    workers: Arc::clone(&worker_feed),
                    router: Arc::clone(router),
                    metrics: registry.clone(),
                })
                .await;
            supervisor.spawn_guarded("mesh-tailscale", tailscale.ended());
        }
    }

    let mut dispatcher = Dispatcher::new(worker_pool.clone(), kernel.clone(), local_peer_id)
        .with_metrics(registry.clone())
        .with_local(Arc::clone(&node))
        .with_spot_checks(cfg.scheduler.spot_checks())
        .with_speculation(cfg.scheduler.speculation());
    if let Some(router) = router {
        let running = router.transports();
        tracing::info!(
            transports = ?running.iter().map(|k| k.as_str()).collect::<Vec<_>>(),
            preferred = cfg.mesh.preferred.as_deref().unwrap_or("-"),
            overrides = cfg.mesh.overrides.len(),
            "remote dispatch enabled"
        );
        let enabled: Vec<_> = [
            (entangle_scheduler::TransportKind::Local, local_on),
            (entangle_scheduler::TransportKind::Tailscale, tailscale_on),
            (entangle_scheduler::TransportKind::Iroh, iroh_on),
        ]
        .into_iter()
        .filter_map(|(kind, on)| on.then_some(kind))
        .collect();
        entangle_bin::mesh::warn_unavailable_choices(&cfg.mesh, &enabled);
        dispatcher = dispatcher.with_remote(Arc::new(RemoteDispatch::with_router(router)));
    }
    // Ask the workers what they can run and how busy they are.
    if let Some(remote) = dispatcher.remote().cloned() {
        let reports = Arc::new(ReportPoller::new(
            remote,
            worker_pool.clone(),
            dispatcher.worker_ttl,
        ));
        supervisor.spawn_guarded("worker-reports", Arc::clone(&reports).run());
        dispatcher = dispatcher.with_reports(reports);
    }
    // Measure the round trip to every live worker for placement (spec §7.3),
    // a bounded number per round.
    if let Some(remote) = dispatcher.remote() {
        if cfg.scheduler.rtt_probe_interval_secs > 0 {
            let prober = entangle_scheduler::RttProber::new(
                Arc::clone(remote),
                worker_pool.clone(),
                dispatcher.worker_ttl,
            );
            let every = std::time::Duration::from_secs(cfg.scheduler.rtt_probe_interval_secs);
            supervisor.spawn_guarded("rtt-prober", prober.run(every));
        }
    }
    // `last_seen_at` of the peers, for `entangle mesh routes` after a restart.
    if let Some(remote) = dispatcher.remote() {
        supervisor.spawn_guarded(
            "last-seen",
            entangle_bin::last_seen::run(Arc::clone(remote.router()), peer_store.clone()),
        );
    }
    let dispatcher = Arc::new(dispatcher);

    // What earlier runs observed about the peers, before any task is placed.
    let reputation = Arc::new(ReputationFile::open(
        config_dir.join(reputation_file::FILE),
        Arc::clone(dispatcher.verifier().reputation()),
    ));
    supervisor.spawn_guarded("reputation-saver", Arc::clone(&reputation).run());

    // ── 3c. Assemble shared DaemonState ──────────────────────────────────────
    // `[node] label` (spec §9.4), else the host name.
    let display_name = match cfg.node_label() {
        Some(label) => label.to_owned(),
        None => std::env::var("HOSTNAME")
            .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_owned()))
            .unwrap_or_else(|_| "entangled".to_owned()),
    };
    let mut daemon_state = DaemonState::new(
        kernel.clone(),
        dispatcher,
        worker_pool,
        peer_store,
        identity,
        display_name,
    )
    .with_trusted_executors(TrustedExecutors::new(compute.trusted))
    .with_metrics(registry.clone());
    daemon_state.register_collectors();

    // ── 3d. Spawn mDNS discovery (when `mesh.local` transport is configured) ─
    // The discovery handle is stored in DaemonState so RPC handlers can call
    // `snapshot_peers()` directly; the browser task handle lives inside
    // `Discovery` and is stopped by `Discovery::shutdown` on daemon exit.
    let mut lan = None;
    if cfg.mesh.transports.iter().any(|t| t == "local") {
        let local = LocalPeer {
            peer_id: daemon_state.local_peer_id,
            display_name: daemon_state.local_display_name.clone(),
            port: 0, // no endpoint yet; its port is announced when it runs
            version: env!("CARGO_PKG_VERSION").into(),
            hardware: Some(hardware),
        };
        let discovery_cfg = DiscoveryConfig {
            local,
            announce_interval_secs: 30,
            channel_capacity: 256,
        };
        match entangle_bin::mesh::lan_discovery(discovery_cfg, &daemon_state.peer_store) {
            Ok(d) => {
                if let Err(e) = entangle_bin::mesh_iroh::start_announcing(&d, &iroh_endpoint) {
                    tracing::warn!(error = %e, "mDNS announce failed — discovery disabled");
                } else {
                    match d.spawn_browser() {
                        Ok(()) => supervisor.spawn_guarded("mdns-browser", d.browser_ended()),
                        Err(e) => {
                            tracing::warn!(error = %e, "mDNS browse failed — peer discovery degraded");
                        }
                    }
                    let d = Arc::new(d);
                    daemon_state.set_discovery(d.clone());
                    // Announce the endpoint's key and address while it runs, so
                    // that trusted peers on the LAN can dial it.
                    supervisor.spawn_guarded(
                        "mesh-announcer",
                        entangle_bin::mesh_iroh::announce_endpoint(
                            d.clone(),
                            iroh_endpoint.clone(),
                        ),
                    );
                    lan = Some(LanSource {
                        discovery: d,
                        routes: local_sightings.clone(),
                        registry: registry.clone(),
                    });
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Discovery::new failed — discovery disabled");
            }
        }
    }

    // Without a remote transport there is nobody to feed.
    if servers.is_some() {
        supervisor.spawn_guarded(
            "worker-feed",
            worker_feed.run(lan, worker_feed::REFRESH_INTERVAL),
        );
    }

    // ── 3e. Metrics endpoint (fails the start on a bad `[metrics]` section) ──
    let metrics_server =
        entangle_bin::metrics_server::MetricsServer::start(&cfg.metrics, registry.clone())
            .await
            .context("starting the metrics endpoint")?;
    if let Some(server) = &metrics_server {
        supervisor.spawn_guarded("metrics-server", server.ended());
    }

    daemon_state = daemon_state.with_plugin_state(plugin_state.clone());
    daemon_state = daemon_state.with_observability(log_hub, trace_store);

    daemon_state = daemon_state.with_config_path(config_path.clone());
    daemon_state = daemon_state.with_diag(entangle_bin::state::MeshDiagSources {
        configured_transports: cfg.mesh.transports.clone(),
        iroh: iroh_endpoint.clone(),
        iroh_directory,
        tailscale: tailscale.diag.clone(),
        metrics_listen: metrics_server.as_ref().map(|m| m.local_addr()),
        node: Some(node),
    });

    let state = Arc::new(daemon_state);

    tracing::info!(
        local_peer_id = %state.local_peer_id,
        "daemon identity ready",
    );

    // ── 4. Shutdown channel (shared with maintenance loop) ────────────────────
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // An ordered stop removes the files that step 5 creates, so the signals
    // are handled before the first of them exists. Until here a signal ends the
    // process at once, also while it waits for a plugin or a program.
    let stop = StopSignals::register().context("registering the stop signals")?;

    // ── 5. Bind the socket and register it for removal on a fault exit
    // BEFORE any supervised task runs: a core task that faults early must
    // find the socket already on disk and registered, never create-after-
    // removal (a stale socket after a real fault). Only the files created here
    // are removed, by device and inode.
    // A failure here is an error of the start (status 1), not a core fault.
    let bound = server::bind(socket_lock).context("opening the RPC socket")?;
    if bound.owner_uid() == 0 {
        tracing::warn!(
            "entangled runs as root and does not drop privileges; run it as a user of its own, \
             as packaging/entangled.service does"
        );
    }
    let owned_files = bound.files().to_vec();
    for file in &owned_files {
        entangle_core::fault::remove_on_fault_exit(file.clone());
    }

    // ── 6. Spawn maintenance loop and the RPC accept loop ─────────────────────
    let precompiler = cfg.runtime.precompile_idle.then(|| {
        entangle_bin::precompile::Precompiler::for_daemon(
            state.clone(),
            config_dir.join("plugins"),
            keyring_path.clone(),
            revocations_path.clone(),
        )
    });
    let maint = MaintenanceLoop::new(Default::default())
        .with_worker_pool(state.worker_pool.clone())
        .with_aot_cache(state.kernel.aot_cache())
        .with_precompiler(precompiler);
    supervisor.spawn("maintenance", maint.run(shutdown_rx.clone()));
    let state_clone = state.clone();
    supervisor.spawn("rpc-server", async move {
        if let Err(e) = server::serve_listener(bound, state_clone).await {
            tracing::error!(error = %e, "RPC server fatal error");
        }
    });
    if kernel.cosign_policy().is_some() {
        let (kernel, registry) = (kernel.clone(), registry.clone());
        tokio::spawn(async move {
            entangle_bin::plugin_state::retry_unchecked(
                &kernel,
                &plugin_state,
                Some(&registry),
                entangle_bin::plugin_state::RETRY_FIRST,
            )
            .await;
        });
    }

    // ── 7. Block on shutdown signal (or a core task ending) ──────────────────
    tokio::select! {
        () = stop.received() => {}
        // Exits with status 70, removing the socket and the token (registered
        // above; the next start would replace stale ones anyway).
        ended = supervisor.next_ended() => ended.exit(),
    }

    tracing::info!("shutting down entangled");

    // Signal the maintenance loop (and any other watchers) to stop.
    shutdown_tx.send(true).ok();
    // The end of the process waits for blocking work, and a cosign check can
    // take a minute.
    if let Some(policy) = kernel.cosign_policy() {
        policy.stop.stop();
    }

    // Stop the core tasks: the accept loop is aborted (in-flight client
    // tasks finish naturally), the maintenance loop has been told to stop.
    supervisor.shutdown().await;

    // Close the scheduler endpoint, flushing connection-close frames so peers
    // see a deliberate shutdown rather than a timeout. This also terminates
    // the accept loop (`accept` yields `Ok(None)` once closed).
    if let Some(transport) = iroh_endpoint.get() {
        transport.shutdown().await;
    }

    tailscale.shutdown().await;
    if let Some(server) = metrics_server {
        server.shutdown().await;
    }

    // Unregister from mDNS (sends a goodbye) and stop the browse task so
    // peers drop us promptly instead of waiting for their TTL to expire.
    if let Some(d) = &state.discovery {
        if let Err(e) = d.shutdown() {
            tracing::warn!(error = %e, "mDNS discovery shutdown failed");
        }
    }

    // The observations since the last write.
    if let Err(e) = reputation.write_blocking().await {
        tracing::warn!(error = %e, "reputation not saved");
    }

    // Remove the socket and the token, unless another file has taken their
    // place since.
    for file in &owned_files {
        let _ = file.remove();
    }

    tracing::info!("entangled stopped");
    // Last: deliver the final span batches. `shutdown` blocks for at most the
    // exporter's request timeout plus one second (spans still unsent then
    // are dropped and counted), so run it off the async worker threads.
    if let Some(exporter) = otel_exporter {
        if let Err(e) = tokio::task::spawn_blocking(move || exporter.shutdown()).await {
            tracing::warn!(error = %e, "OTLP exporter shutdown task failed");
        }
    }
    Ok(())
}

/// The signals that stop the daemon in order: SIGTERM, and SIGINT (Ctrl-C).
#[cfg(unix)]
struct StopSignals {
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl StopSignals {
    /// From now on the signals do not end the process by themselves. One that
    /// arrives before [`Self::received`] is called is kept.
    fn register() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    async fn received(mut self) {
        let name = tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        };
        tracing::info!("received {name}");
    }
}

// ── `status` subcommand ───────────────────────────────────────────────────────

async fn status(args: StatusArgs) -> anyhow::Result<()> {
    let socket_path = match args.socket {
        Some(path) => path,
        None => config::default_socket_path().context("resolving default socket path")?,
    };
    print!("{}", version_line(&socket_path, STATUS_TIMEOUT).await?);
    Ok(())
}

// ── Identity helper ───────────────────────────────────────────────────────────

/// Best-effort detection of local hardware for mDNS advertisement.
///
/// Delegates to [`entangle_mesh_local::hardware::detect`], which reads CPU
/// count, total memory, the best GPU (backend + VRAM) and any NPU from
/// sysfs/procfs on Linux and `sysctl` on macOS. Fields it cannot determine
/// stay at their "unknown" values; network bandwidth is not measured.
fn detect_hardware() -> HardwareAdvert {
    entangle_mesh_local::hardware::detect()
}

/// Load the identity keypair from `path`, or generate and persist a new one.
///
/// A new key file has mode `0600` and its whole content from the moment it
/// exists, and never replaces another one (see
/// [`entangle_fsutil::create_private_file`]). All I/O errors propagate; nothing
/// about key persistence is best-effort.
fn ensure_identity(path: &Path) -> anyhow::Result<IdentityKeyPair> {
    if path.exists() {
        let pem = std::fs::read_to_string(path).context("read identity.key")?;
        return IdentityKeyPair::from_pem(&pem)
            .map_err(|e| anyhow::anyhow!("parse identity.key: {e}"));
    }

    let kp = IdentityKeyPair::generate();
    entangle_fsutil::create_private_file(path, kp.to_pem().as_bytes())
        .with_context(|| format!("creating {}", path.display()))?;
    Ok(kp)
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn ensure_identity_creates_with_mode_0600_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("identity.key");

        let kp1 = ensure_identity(&path).expect("generate identity");
        assert!(path.exists(), "identity.key must be persisted");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "identity.key must be owner-only from creation");
        }

        // Second call loads the same key instead of regenerating.
        let kp2 = ensure_identity(&path).expect("reload identity");
        assert_eq!(
            kp1.public().as_bytes(),
            kp2.public().as_bytes(),
            "reload must yield the same keypair"
        );
    }

    #[test]
    fn ensure_identity_propagates_unwritable_parent_error() {
        // A parent that is a *file* makes create_dir_all fail — the error must
        // propagate instead of being swallowed.
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"not a dir").unwrap();
        let path = blocker.join("identity.key");
        assert!(ensure_identity(&path).is_err());
    }

    #[test]
    fn ensure_identity_corrupt_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        std::fs::write(&path, b"not a pem").unwrap();
        assert!(ensure_identity(&path).is_err());
    }
}
