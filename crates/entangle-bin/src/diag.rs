//! `diag/mesh`: the mesh triage report behind `entangle diag mesh`.
//!
//! The report answers "why can't I reach peer X?" from the daemon's point of
//! view: which transports are configured and which actually started, the
//! addresses this node can be reached at, whether the tailnet is up, and, for
//! every paired peer, each path a transport currently knows (mDNS sighting,
//! iroh address-book entry, tailscale candidate) and how remote dispatch
//! picks among them (the order it would try, what it skips and why, and the
//! transport it last used), and what placement knows about it as a worker.
//! With `probe`, it also measures a round trip on every path that can carry
//! one.
//!
//! # How a probe works
//!
//! Every probe is a scheduler *control frame* naming a task that does not
//! exist, sent over that one path. The peer authenticates the connection,
//! checks its allowlist and answers `UnknownTask` without running anything.
//! Receiving any answer proves the path end to end (dial, handshake,
//! authorization, framing); `NotAuthorized` is reported as
//! reachable-but-not-trusted-by-them.
//!
//! * **iroh** — over the iroh endpoint to the address-book entry.
//! * **tailscale** — over the tailnet session (`entangle/scheduler/1`
//!   selected on the connection).
//! * **mDNS** — a sighting is passive, but when this node runs the iroh
//!   endpoint and the sighting advertises a key and mesh port, the LAN path
//!   (`local`) is probed directly.
//!
//! Probes run concurrently, one task per `(peer, path)`, each bounded by the
//! caller's timeout (clamped to [`MAX_PROBE_TIMEOUT`]).

use crate::state::DaemonState;
use entangle_peers::TrustLevel;
use entangle_rpc::methods::{
    DiagEndpoint, DiagMeshResult, DiagPath, DiagPeer, DiagRoute, DiagTailscale,
};
use entangle_scheduler::transport::DialTarget;
use entangle_scheduler::work_unit::hash_canonical;
use entangle_scheduler::{
    ControlAction, ControlFrame, DispatchError, RemoteErrorCode, TailscaleLink, TransportKind,
    TransportRouter,
};
use entangle_types::peer_id::PeerId;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Upper bound on a client-supplied probe timeout.
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Probe timeout when the caller sends `0`.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// The transports that are running: `local` (mDNS discovery), `iroh`,
/// `tailscale`. A started tailscale transport is listed whether or not the
/// tailnet is currently up (`diag/mesh` reports that separately).
pub(crate) fn active_transports(state: &DaemonState) -> Vec<String> {
    [
        ("local", state.discovery.is_some()),
        ("iroh", state.diag.iroh.get().is_some() && !lan_only(state)),
        ("tailscale", state.diag.tailscale.get().is_some()),
    ]
    .into_iter()
    .filter(|&(_, running)| running)
    .map(|(name, _)| name.to_owned())
    .collect()
}

/// Whether the iroh endpoint serves only the LAN, because `"local"` is enabled
/// and `"iroh"` is not.
fn lan_only(state: &DaemonState) -> bool {
    let configured = |name: &str| state.diag.configured_transports.iter().any(|t| t == name);
    configured("local") && !configured("iroh")
}

/// Build the mesh report. See the module docs.
pub async fn mesh_report(
    state: &DaemonState,
    probe: bool,
    probe_timeout: Duration,
) -> DiagMeshResult {
    let timeout = if probe_timeout.is_zero() {
        DEFAULT_PROBE_TIMEOUT
    } else {
        probe_timeout.min(MAX_PROBE_TIMEOUT)
    };
    let diag = &state.diag;

    // ── transports and local endpoints ─────────────────────────────────────
    let active = active_transports(state);
    let mut endpoints = Vec::new();
    if let Some(iroh) = diag.iroh.get() {
        let transport = if lan_only(state) { "local" } else { "iroh" };
        for address in iroh.node_addrs_with_relay() {
            endpoints.push(DiagEndpoint {
                transport: transport.into(),
                address,
            });
        }
    }
    let running_tailscale = diag.tailscale.get();
    let tailscale = running_tailscale.as_ref().map(|ts| {
        endpoints.push(DiagEndpoint {
            transport: "tailscale".into(),
            address: ts.transport.local_addr().to_string(),
        });
        let snap = ts.liveness.borrow().clone();
        DiagTailscale {
            state: snap
                .state
                .as_ref()
                .map_or("unknown", |s| s.label())
                .to_owned(),
            reason: snap
                .state
                .as_ref()
                .and_then(|s| s.reason())
                .map(str::to_owned),
            since_secs: snap
                .since
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .map(|d| d.as_secs()),
            since_unix_secs: snap
                .since
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
            transitions: snap.transitions,
            candidates: ts.transport.candidates().len(),
        }
    });
    if let Some(addr) = diag.metrics_listen {
        endpoints.push(DiagEndpoint {
            transport: "metrics".into(),
            address: addr.to_string(),
        });
    }

    // ── per-peer paths ─────────────────────────────────────────────────────
    let sightings: HashMap<PeerId, _> = match &state.discovery {
        Some(d) => d
            .snapshot_peers()
            .await
            .into_iter()
            .map(|p| (p.peer_id, p))
            .collect(),
        None => HashMap::new(),
    };
    let candidates: HashMap<PeerId, _> = running_tailscale
        .as_ref()
        .map(|ts| {
            ts.transport
                .candidates()
                .into_iter()
                .map(|c| (c.peer_id, c))
                .collect()
        })
        .unwrap_or_default();

    let mut trusted: Vec<_> = state
        .peer_store
        .list()
        .into_iter()
        .filter(|p| p.trust.may_connect())
        .collect();
    trusted.sort_by_key(|p| p.peer_id.to_hex());

    let router = state.dispatcher.remote().map(|r| Arc::clone(r.router()));
    let has_local = router
        .as_ref()
        .is_some_and(|r| r.transports().contains(&TransportKind::Local));

    let workers = state.worker_pool.snapshot(state.dispatcher.worker_ttl);

    let mut peers = Vec::with_capacity(trusted.len());
    // (peer index, path index, future) for probes, collected then joined.
    let mut probes = tokio::task::JoinSet::new();
    for (pi, tp) in trusted.iter().enumerate() {
        let mut paths = Vec::new();
        if let Some(seen) = sightings.get(&tp.peer_id) {
            let ago = seen.last_seen.elapsed().map(|d| d.as_secs()).unwrap_or(0);
            let ips: Vec<String> = seen.addresses.iter().map(|a| a.to_string()).collect();
            let pi_path = paths.len();
            if probe && has_local && seen.is_dialable() {
                if let Some(remote) = state.dispatcher.remote().cloned() {
                    let peer = tp.peer_id;
                    probes.spawn(async move {
                        (
                            pi,
                            pi_path,
                            probe_via(&remote, peer, TransportKind::Local, timeout).await,
                        )
                    });
                }
            }
            paths.push(DiagPath {
                transport: "mdns".into(),
                address: ips.first().map(|ip| match seen.port {
                    // Announced without an endpoint that could be dialled.
                    0 => ip.clone(),
                    port => format!("{ip}:{port}"),
                }),
                detail: format!(
                    "sighted {ago}s ago ({} address{}; unauthenticated, passive)",
                    ips.len(),
                    if ips.len() == 1 { "" } else { "es" }
                ),
                rtt_ms: None,
                probe_error: None,
            });
        }
        if let Some(iroh_peer) = diag.iroh_directory.as_ref().and_then(|d| {
            use entangle_scheduler::PeerAddressBook as _;
            d.lookup(&tp.peer_id)
        }) {
            let pi_path = paths.len();
            paths.push(DiagPath {
                transport: "iroh".into(),
                address: Some(iroh_peer.addr.to_string()),
                detail: {
                    let more = match iroh_peer.extra_addrs.len() {
                        0 => String::new(),
                        n => format!(", {n} more"),
                    };
                    let relay = iroh_peer
                        .relay
                        .as_ref()
                        .map_or_else(String::new, |r| format!(", relay {r}"));
                    format!("address book ([scheduler] peers or pairing{more}){relay}")
                },
                rtt_ms: None,
                probe_error: None,
            });
            if probe {
                match state.dispatcher.remote().cloned() {
                    Some(remote) => {
                        let peer = tp.peer_id;
                        probes.spawn(async move {
                            (
                                pi,
                                pi_path,
                                probe_via(&remote, peer, TransportKind::Iroh, timeout).await,
                            )
                        });
                    }
                    None => paths[pi_path].probe_error = Some("no iroh transport running".into()),
                }
            }
        }
        if let Some(cand) = candidates.get(&tp.peer_id) {
            let pi_path = paths.len();
            paths.push(DiagPath {
                transport: "tailscale".into(),
                address: Some(cand.addr.to_string()),
                detail: if cand.magic_dns.is_empty() {
                    "tailnet candidate".into()
                } else {
                    format!("tailnet candidate ({})", cand.magic_dns)
                },
                rtt_ms: None,
                probe_error: None,
            });
            if probe {
                if let Some(ts) = &running_tailscale {
                    let link = TailscaleLink::new(ts.transport.clone(), ts.liveness.clone());
                    let cand = cand.clone();
                    probes.spawn(async move {
                        (pi, pi_path, probe_tailscale(&link, cand, timeout).await)
                    });
                }
            }
        }
        let route = router.as_ref().map(|r| route_of(r, &tp.peer_id));
        let worker = workers.get(&tp.peer_id).map(|worker| {
            let sighted = sightings.get(&tp.peer_id).is_some_and(|seen| {
                crate::worker_feed::worker_info_of_dialable(seen, &tp.display_name).is_some()
            });
            crate::capabilities::diag_peer(worker, sighted)
        });
        peers.push(DiagPeer {
            peer_id: tp.peer_id.to_hex(),
            display_name: tp.display_name.clone(),
            trust: match tp.trust {
                TrustLevel::Trusted => "trusted",
                TrustLevel::Observer => "observer",
                TrustLevel::Revoked => "revoked",
            }
            .into(),
            paths,
            route,
            worker,
        });
    }

    while let Some(joined) = probes.join_next().await {
        if let Ok((pi, path, outcome)) = joined {
            let slot = &mut peers[pi].paths[path];
            match outcome {
                ProbeOutcome::Rtt(ms) => slot.rtt_ms = Some(ms),
                ProbeOutcome::ReachedButRefused(ms, why) => {
                    slot.rtt_ms = Some(ms);
                    slot.probe_error = Some(why);
                }
                ProbeOutcome::Failed(why) => slot.probe_error = Some(why),
            }
        }
    }

    let trusted_ids: std::collections::HashSet<PeerId> =
        trusted.iter().map(|p| p.peer_id).collect();
    DiagMeshResult {
        local_peer_id: state.local_peer_id.to_hex(),
        local_display_name: state.local_display_name.clone(),
        transports_configured: diag.configured_transports.clone(),
        transports_active: active,
        endpoints,
        tailscale,
        peers,
        untrusted_sightings: sightings
            .keys()
            .filter(|id| !trusted_ids.contains(id) && **id != state.local_peer_id)
            .count(),
        mdns_name_contested: state.discovery.as_ref().is_some_and(|d| d.name_contested()),
        probed: probe,
        peer_store_error: state.peer_store.check().err().map(|e| e.to_string()),
        local_worker: diag
            .node
            .as_ref()
            .map(|node| crate::capabilities::diag_local(node, &state.worker_pool)),
    }
}

enum ProbeOutcome {
    /// An answer arrived after this many milliseconds.
    Rtt(f64),
    /// The peer answered but declined us.
    ReachedButRefused(f64, String),
    /// No answer.
    Failed(String),
}

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1000.0
}

/// How dispatch would route to `peer`, and what it last used.
fn route_of(router: &TransportRouter, peer: &PeerId) -> DiagRoute {
    let plan = router.plan(peer);
    let last = router.last_route(peer);
    DiagRoute {
        order: plan
            .candidates
            .iter()
            .map(|c| c.transport.as_str().to_owned())
            .collect(),
        skipped: plan
            .skipped
            .iter()
            .map(|s| format!("{}: {}", s.transport, s.reason))
            .collect(),
        last_used: last.as_ref().map(|r| r.transport.as_str().to_owned()),
        last_used_secs: last
            .and_then(|r| SystemTime::now().duration_since(r.at).ok())
            .map(|d| d.as_secs()),
        overridden: router.policy().has_override(peer),
        unanswered: router
            .unanswered(peer)
            .iter()
            .map(|k| k.as_str().to_owned())
            .collect(),
    }
}

/// A control frame about a task that does not exist: answered with
/// `UnknownTask` after authentication and authorization, executing nothing.
fn probe_frame() -> ControlFrame {
    ControlFrame {
        task_id: *uuid::Uuid::new_v4().as_bytes(),
        action: ControlAction::SetPolicy {
            policy: Vec::new(),
            policy_hash: hash_canonical(&[]),
        },
    }
}

async fn probe_via(
    remote: &entangle_scheduler::RemoteDispatch,
    peer: PeerId,
    transport: TransportKind,
    timeout: Duration,
) -> ProbeOutcome {
    let started = Instant::now();
    classify(
        started,
        remote
            .send_control_via(peer, probe_frame(), timeout, Some(transport))
            .await,
    )
}

fn classify(
    started: Instant,
    answer: Result<entangle_scheduler::work_unit::PolicyHash, DispatchError>,
) -> ProbeOutcome {
    match answer {
        // Not expected (the task id is random) but still an answer.
        Ok(_) => ProbeOutcome::Rtt(ms(started)),
        Err(DispatchError::RemoteRejected {
            code: RemoteErrorCode::UnknownTask,
            ..
        }) => ProbeOutcome::Rtt(ms(started)),
        Err(DispatchError::RemoteRejected {
            code: RemoteErrorCode::NotAuthorized,
            ..
        }) => ProbeOutcome::ReachedButRefused(
            ms(started),
            "reached, but that peer does not trust this node (NotAuthorized)".into(),
        ),
        Err(DispatchError::RemoteRejected { code, .. }) => {
            ProbeOutcome::ReachedButRefused(ms(started), format!("reached; peer answered {code}"))
        }
        Err(e) => {
            let text = e.to_string();
            // The peer's endpoint closed the connection after the handshake:
            // it was reached, and the text says why it refused.
            if text.contains(entangle_mesh_iroh::REFUSED_CODE) {
                ProbeOutcome::ReachedButRefused(ms(started), text)
            } else {
                ProbeOutcome::Failed(text)
            }
        }
    }
}

/// Probe a tailnet candidate directly (whatever the routing policy says).
async fn probe_tailscale(
    link: &TailscaleLink,
    peer: entangle_mesh_tailscale::TailscalePeer,
    timeout: Duration,
) -> ProbeOutcome {
    let started = Instant::now();
    classify(
        started,
        entangle_scheduler::send_control_over(
            link,
            &DialTarget::Tailscale(peer),
            probe_frame(),
            timeout,
        )
        .await,
    )
}
