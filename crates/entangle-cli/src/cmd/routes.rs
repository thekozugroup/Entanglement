//! `entangle mesh routes` — per-peer reachability across transports (spec
//! §6.4).
//!
//! For every trusted peer: which of this node's transports can reach it
//! right now, which one the router tries first, and — when none can — a
//! prescriptive hint naming the literal command to run. Built from the
//! daemon's `diag/mesh` report (the same data as `entangle diag mesh`); with
//! no daemon running, only the configuration is known and the report says
//! so.
//!
//! **No bridging.** A node that shares no transport with a peer cannot reach
//! it; relaying through a third node that has both is deferred (spec §6.4
//! "Opt-in bridging" is not implemented), and the output says so.

use std::collections::HashMap;
use std::fmt::Write as _;

use entangle_rpc::methods::{DiagMeshParams, DiagMeshResult, DiagPeer};
use entangle_rpc::{Client as RpcClient, RpcError};
use entangle_types::peer_id::PeerId;
use serde::Serialize;

/// What the output says about bridging.
pub const NO_BRIDGING: &str = "transport bridging is not supported (deferred, spec §6.4): a peer \
                               that shares no transport with this node cannot be reached through \
                               another node";

/// How old the last contact with a peer may be for a path to count as
/// reachable. The daemon asks every worker for its report about
/// every 20 s and measures its round trip once a minute, so a peer that
/// answers is contacted several times in this time.
pub const CONTACT_FRESH_SECS: u64 = 180;

/// Why a peer turned this node down ([`RouteRow::refusal`]).
const NOT_ACCEPTED: &str = "that peer does not accept work from this node";
const OTHER_VERSION: &str = "that peer speaks another protocol version";
const REFUSED: &str = "that peer refused the request";

/// One trusted peer.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RouteRow {
    /// Peer id (hex).
    pub peer_id: String,
    /// Display name from the peer store.
    pub display_name: String,
    /// Short fingerprint of its key, when known.
    pub fingerprint: Option<String>,
    /// `trusted` or `observer`.
    pub trust: String,
    /// Seconds since this node last heard from it: an answered request or
    /// probe, its capability report, or the time kept in `last-seen.toml`.
    pub last_seen_secs: Option<u64>,
    /// This node's transports that know a path to it **and** that the
    /// router would use for it (`local`, `iroh`, `tailscale`); for an
    /// observer, which gets no work, the running ones that its route policy
    /// allows. With `--probe`, only those that answered. Without it, a
    /// transport counts
    /// only with an answered request over it in the last
    /// [`CONTACT_FRESH_SECS`]; a tailnet candidate answered discovery and
    /// counts as it is.
    pub reachable: Vec<String>,
    /// Transports the router would use for a path (address book, mDNS
    /// sighting) without a recent contact: configured, not known to work.
    pub configured: Vec<String>,
    /// Transports the router would use whose last try got no answer: not
    /// reachable and not configured. When the daemon's last question for a
    /// report failed, nothing was answered since and the daemon names no
    /// transport, this is all of them. Not set with `--probe`.
    pub failed: Vec<String>,
    /// Why the peer turned this node down: its answer to the daemon's last
    /// question or, with `--probe`, to the probe. No path is reachable or
    /// configured then.
    pub refusal: Option<String>,
    /// Transports with a path to it that the router will not use: a
    /// passive mDNS sighting when this node has nothing that carries work
    /// (no router), or a transport its `[mesh.overrides]` entry leaves out.
    pub seen: Vec<String>,
    /// Whether a per-peer `[mesh.overrides]` entry decides its route.
    pub overridden: bool,
    /// The order the router would try (first = its pick).
    pub route: Vec<String>,
    /// Transports the router skips, each `transport: reason`.
    pub skipped: Vec<String>,
    /// The router's first choice.
    pub picked: Option<String>,
    /// The transport that last carried traffic to it.
    pub last_used: Option<String>,
    /// Seconds since then.
    pub last_used_secs: Option<u64>,
    /// What to do when it is not reachable.
    pub hints: Vec<String>,
}

/// The whole report (`--json`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RoutesReport {
    /// This node's label.
    pub label: String,
    /// This node's peer id, when known.
    pub peer_id: Option<String>,
    /// Short fingerprint of this node's key, when known.
    pub fingerprint: Option<String>,
    /// `[mesh] transports`.
    pub transports_configured: Vec<String>,
    /// Transports actually running (`None` when the daemon is not running).
    pub transports_running: Option<Vec<String>>,
    /// Whether the data came from a running daemon.
    pub daemon_running: bool,
    /// Trusted peers.
    pub peers: Vec<RouteRow>,
    /// The bridging statement.
    pub bridging: &'static str,
}

const ALL: [&str; 3] = ["local", "tailscale", "iroh"];

/// Hints for a peer no running transport can reach. `overridden`: its
/// route is fixed by a `[mesh.overrides]` entry for `peer_id`.
/// `has_address`: the address book has an entry for it.
fn hints_for(
    name: &str,
    peer_id: &str,
    overridden: bool,
    has_address: bool,
    configured: &[String],
    running: &[String],
    tailnet: Option<&str>,
) -> Vec<String> {
    let has = |list: &[String], t: &str| list.iter().any(|x| x == t);
    let mut out = Vec::new();
    if overridden {
        out.push(format!(
            "{name}'s route is fixed by its [mesh.overrides] entry, which no running transport \
             can satisfy now: `entangle config get mesh.overrides.{peer_id}` shows it, \
             `entangle config unset mesh.overrides.{peer_id}` restores the default order"
        ));
    }
    for t in ALL {
        if !has(configured, t) {
            out.push(format!(
                "if {name} uses mesh.{t}, enable it here: entangle config set mesh.{t}.enabled true"
            ));
        } else if !has(running, t) {
            out.push(format!(
                "mesh.{t} is configured but not running on this node: see the daemon log and \
                 `entangle diag mesh`"
            ));
        }
    }
    if !has(running, "tailscale") {
        out.push(crate::cmd::pairnet::UDP_BLOCKED_HINT.to_owned());
    }
    if has(running, "local") {
        out.push(format!(
            "mesh.local: is {name} on this LAN, running entangled, with mDNS allowed, and paired \
             with this node on its side too?"
        ));
    }
    if has(running, "iroh") && has_address {
        out.push(format!(
            "mesh.iroh: is {name} running, and is its address still right? It comes from \
             pairing or from [scheduler] peers (`entangle config get scheduler.peers`)"
        ));
    } else if has(running, "iroh") {
        // Pairing stores an address only if it names a relay.
        out.push(format!(
            "mesh.iroh: add {name}'s <pubkey-hex>@host:port address to [scheduler] peers \
             (`entangle config get scheduler.peers`, then `entangle config set scheduler.peers \
             <list>`), or pair with {name} again if both devices use relays"
        ));
    }
    if has(running, "tailscale") {
        match tailnet {
            Some(state) if state != "active" => out.push(format!(
                "mesh.tailscale: the tailnet is {state} on this node: run `tailscale up`"
            )),
            _ => out.push(format!(
                "mesh.tailscale: is {name} online in the tailnet with mesh.tailscale enabled?"
            )),
        }
    }
    if !running.is_empty() {
        out.push(format!(
            "or ask {name} to enable a transport this node runs ({}), or pair over one you share",
            running.join(", ")
        ));
    }
    out.push(NO_BRIDGING.to_owned());
    out
}

fn fingerprint_of(keys: &HashMap<String, String>, peer_id: &str) -> Option<String> {
    let key: [u8; 32] = hex::decode(keys.get(peer_id)?).ok()?.try_into().ok()?;
    Some(entangle_pairing::ShortFingerprint::from_public_key(&key).to_string())
}

/// Why `p` turned this node down. With a probe, only what the probes say
/// counts, and nothing when one of them was answered cleanly. Without it, the
/// answer to the daemon's last question for a report counts; the daemon asks
/// an observer none, so what it holds about one is old.
fn refusal_of(p: &DiagPeer, probed: bool) -> Option<&'static str> {
    if !probed {
        let worker = p.worker.as_ref().filter(|_| p.trust != "observer")?;
        return match worker.report.as_str() {
            "not-authorized" => Some(NOT_ACCEPTED),
            "other-version" => Some(OTHER_VERSION),
            _ => None,
        };
    }
    if p.paths
        .iter()
        .any(|x| x.rtt_ms.is_some() && x.probe_error.is_none())
    {
        return None;
    }
    let says = |needles: &[&str]| {
        p.paths
            .iter()
            .filter_map(|x| x.probe_error.as_deref())
            .any(|e| needles.iter().any(|n| e.contains(n)))
    };
    if says(&["NotAuthorized", "does not trust this node"]) {
        Some(NOT_ACCEPTED)
    } else if says(&["ENTANGLE-E0330", "unsupported-version"]) {
        Some(OTHER_VERSION)
    } else if p.paths.iter().any(|x| x.rtt_ms.is_some()) {
        Some(REFUSED)
    } else {
        None
    }
}

/// What to do about a refusal.
fn refusal_hints(name: &str, why: &str, probed: bool) -> Vec<String> {
    let mut hints = vec![match why {
        NOT_ACCEPTED => format!(
            "check that {name} lists this node as trusted (`entangle peers list` there), or pair \
             the two again with `entangle pair`"
        ),
        OTHER_VERSION => format!("run the same Entanglement version here and on {name}"),
        _ => format!("`entangle diag mesh --probe` shows what {name} answered"),
    }];
    if !probed {
        hints.push("`entangle mesh routes --probe` asks it again now".to_owned());
    }
    hints
}

/// Build the report from the daemon's `diag/mesh` answer. `keys` maps peer
/// id to public key (from `peers.toml`), for the fingerprints.
pub fn from_diag(r: &DiagMeshResult, keys: &HashMap<String, String>) -> RoutesReport {
    let tailnet = r.tailscale.as_ref().map(|t| t.state.as_str());
    let peers = r
        .peers
        .iter()
        .map(|p| {
            let observer = p.trust == "observer";
            // Reachable means the router would use it (spec §6.4: evaluated
            // against actual connectivity), not just that a path is known:
            // with no router (no route plan) nothing carries work to the
            // peer, and a transport outside its plan (an override, a down
            // link) is only "seen". The router plans nothing for an observer,
            // which gets no work; what its plan skips are the transports the
            // policy allows for it, and the running ones can reach it.
            let usable = |t: &str| {
                p.route.as_ref().is_some_and(|plan| {
                    if observer && plan.order.is_empty() {
                        r.transports_active.iter().any(|a| a == t)
                            && plan
                                .skipped
                                .iter()
                                .any(|s| s.split_once(':').is_some_and(|(k, _)| k == t))
                    } else {
                        plan.order.iter().any(|o| o == t)
                    }
                })
            };
            let mut reachable: Vec<String> = Vec::new();
            let mut seen: Vec<String> = Vec::new();
            let mut configured: Vec<String> = Vec::new();
            // The router records the transport of every request that was
            // answered: dispatches, capability reports, round-trip probes.
            let contacted = |t: &str| {
                p.route.as_ref().is_some_and(|plan| {
                    plan.last_used.as_deref() == Some(t)
                        && plan.last_used_secs.is_some_and(|s| s <= CONTACT_FRESH_SECS)
                })
            };
            // The daemon names the transports whose last try got no answer. A
            // question that failed without one of them being named hides
            // every path, unless a request was answered after it: the router
            // records every answer, also one that is no valid report.
            let question_failed = p.route.as_ref().is_some_and(|plan| {
                p.worker.as_ref().is_some_and(|w| {
                    // Both ages are whole seconds, and the answer is
                    // recorded just before the question ends.
                    let answered_since = w
                        .question_age_secs
                        .zip(plan.last_used_secs)
                        .is_some_and(|(asked, used)| used <= asked.saturating_add(1));
                    w.report == "failed" && !answered_since
                })
            });
            // Only of a path the router plans: a probe tries all of them now,
            // and an observer, which has no plan, is asked nothing.
            let path_failed = |t: &str| {
                !r.probed
                    && p.route.as_ref().is_some_and(|plan| {
                        plan.order.iter().any(|o| o == t)
                            && (plan.unanswered.iter().any(|u| u == t)
                                || (question_failed && plan.unanswered.is_empty()))
                    })
            };
            let mut failed: Vec<String> = Vec::new();
            let refusal = refusal_of(p, r.probed);
            for path in &p.paths {
                let t = if path.transport == "mdns" {
                    "local"
                } else {
                    path.transport.as_str()
                };
                let answered = !r.probed || (path.rtt_ms.is_some() && path.probe_error.is_none());
                if !answered || refusal.is_some() {
                    continue;
                }
                if path_failed(t) {
                    if !failed.iter().any(|x| x == t) {
                        failed.push(t.to_owned());
                    }
                    continue;
                }
                // A tailnet candidate answered the identity handshake of
                // discovery. A sighting is passive and an address-book entry
                // is only what the operator wrote.
                let no_contact = !r.probed && path.transport != "tailscale" && !contacted(t);
                let list = match (usable(t), no_contact) {
                    (true, false) => &mut reachable,
                    (true, true) => &mut configured,
                    (false, _) => &mut seen,
                };
                if !list.iter().any(|x| x == t) {
                    list.push(t.to_owned());
                }
            }
            let overridden = p.route.as_ref().is_some_and(|r| r.overridden);
            let route = p.route.clone().unwrap_or_default();
            let name = if p.display_name.is_empty() {
                p.peer_id.clone()
            } else {
                p.display_name.clone()
            };
            let has_address = p.paths.iter().any(|x| x.transport == "iroh");
            let hints = if !reachable.is_empty() {
                Vec::new()
            } else if let Some(why) = refusal {
                refusal_hints(&name, why, r.probed)
            } else if !configured.is_empty() {
                vec![format!(
                    "no contact with {name} over mesh.{} in the last {CONTACT_FRESH_SECS}s: \
                     `entangle mesh routes --probe` tries it now",
                    configured.join(", mesh.")
                )]
            } else if !failed.is_empty() {
                let mut hints = vec![format!(
                    "the last try to reach {name} over mesh.{} got no answer: `entangle mesh \
                     routes --probe` tries every path now",
                    failed.join(", mesh.")
                )];
                hints.extend(hints_for(
                    &name,
                    &p.peer_id,
                    overridden,
                    has_address,
                    &r.transports_configured,
                    &r.transports_active,
                    tailnet,
                ));
                hints
            } else {
                hints_for(
                    &name,
                    &p.peer_id,
                    overridden,
                    has_address,
                    &r.transports_configured,
                    &r.transports_active,
                    tailnet,
                )
            };
            // The record of the router, the age of the report and a probe
            // that was answered are all times at which the peer was heard.
            // The router does not record probes.
            let report_age = p.worker.as_ref().and_then(|w| w.report_age_secs);
            let probed_now = r.probed && p.paths.iter().any(|x| x.rtt_ms.is_some());
            let last_seen_secs = [probed_now.then_some(0), route.last_used_secs, report_age]
                .into_iter()
                .flatten()
                .min();
            RouteRow {
                peer_id: p.peer_id.clone(),
                display_name: p.display_name.clone(),
                fingerprint: fingerprint_of(keys, &p.peer_id),
                trust: p.trust.clone(),
                last_seen_secs,
                reachable,
                configured,
                failed,
                refusal: refusal.map(str::to_owned),
                seen,
                overridden,
                picked: route.order.first().cloned(),
                route: route.order,
                skipped: route.skipped,
                last_used: route.last_used,
                last_used_secs: route.last_used_secs,
                hints,
            }
        })
        .collect();
    RoutesReport {
        label: r.local_display_name.clone(),
        peer_id: Some(r.local_peer_id.clone()),
        fingerprint: None,
        transports_configured: r.transports_configured.clone(),
        transports_running: Some(r.transports_active.clone()),
        daemon_running: true,
        peers,
        bridging: NO_BRIDGING,
    }
}

/// The configuration-only report (no daemon): reachability is unknown.
pub fn offline(
    label: String,
    peer_id: Option<String>,
    configured: Vec<String>,
    peers: &[entangle_peers::TrustedPeer],
) -> RoutesReport {
    let mut peers: Vec<_> = peers.iter().filter(|p| p.trust.may_connect()).collect();
    peers.sort_by_key(|p| p.peer_id.to_hex());
    let keys: HashMap<String, String> = peers
        .iter()
        .map(|p| (p.peer_id.to_hex(), p.public_key_hex.clone()))
        .collect();
    let rows = peers
        .iter()
        .map(|p| {
            let id = p.peer_id.to_hex();
            let hints = if configured.is_empty() {
                hints_for(&p.display_name, &id, false, false, &configured, &[], None)
            } else {
                vec!["start the daemon (`entangled run`) to see which transports reach it".into()]
            };
            RouteRow {
                fingerprint: fingerprint_of(&keys, &id),
                trust: if p.trust.may_execute() {
                    "trusted".into()
                } else {
                    "observer".into()
                },
                last_seen_secs: None,
                peer_id: id,
                display_name: p.display_name.clone(),
                reachable: Vec::new(),
                configured: Vec::new(),
                failed: Vec::new(),
                refusal: None,
                seen: Vec::new(),
                overridden: false,
                route: Vec::new(),
                skipped: Vec::new(),
                picked: None,
                last_used: None,
                last_used_secs: None,
                hints,
            }
        })
        .collect();
    RoutesReport {
        label,
        peer_id,
        fingerprint: None,
        transports_configured: configured,
        transports_running: None,
        daemon_running: false,
        peers: rows,
        bridging: NO_BRIDGING,
    }
}

/// Add what only this side has: the stored times at which the peers answered
/// ([`entangle_peers::PeerStore::last_seen`]), which outlive a restart of the
/// daemon, and the fingerprint of this node's key (only when the key belongs
/// to the node the report is about). `now` is in Unix seconds.
pub fn add_local(
    report: &mut RoutesReport,
    answered: &HashMap<PeerId, u64>,
    own_key: Option<&[u8; 32]>,
    now: u64,
) {
    report.fingerprint = own_key
        .filter(|key| {
            report.peer_id.as_deref() == Some(&*PeerId::from_public_key_bytes(key).to_hex())
        })
        .map(|key| entangle_pairing::ShortFingerprint::from_public_key(key).to_string());
    for row in &mut report.peers {
        let stored = PeerId::from_hex(&row.peer_id)
            .ok()
            .and_then(|id| answered.get(&id))
            .map(|at| now.saturating_sub(*at));
        row.last_seen_secs = [row.last_seen_secs, stored].into_iter().flatten().min();
    }
}

/// An age in the largest unit that is at least one.
fn ago(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// What a running daemon knows about reaching a peer, in one cell. `entangle
/// diag mesh` shows the same.
pub fn reach_summary(p: &RouteRow) -> String {
    if !p.reachable.is_empty() && !p.configured.is_empty() {
        format!(
            "{} (configured: {})",
            p.reachable.join(", "),
            p.configured.join(", ")
        )
    } else if !p.reachable.is_empty() {
        p.reachable.join(", ")
    } else if let Some(why) = &p.refusal {
        format!("NOT REACHABLE ({why})")
    } else if !p.configured.is_empty() {
        format!("configured: {} (no contact)", p.configured.join(", "))
    } else if !p.failed.is_empty() {
        "NOT REACHABLE (last try failed)".to_owned()
    } else if !p.seen.is_empty() {
        format!("NOT REACHABLE (seen: {})", p.seen.join(", "))
    } else {
        "NOT REACHABLE".to_owned()
    }
}

/// Render for a terminal.
pub fn render_text(r: &RoutesReport) -> String {
    let mut out = String::new();
    let list = |v: &[String]| {
        if v.is_empty() {
            "-".to_owned()
        } else {
            v.join(", ")
        }
    };
    let rows: Vec<[String; 5]> = std::iter::once([
        format!("{}  (this node)", r.label),
        r.fingerprint
            .clone()
            .or_else(|| r.peer_id.clone())
            .unwrap_or_else(|| "-".into()),
        r.transports_running
            .as_deref()
            .map_or_else(|| list(&r.transports_configured), list),
        "-".into(),
        "-".into(),
    ])
    .chain(r.peers.iter().map(|p| {
        let name = if p.display_name.is_empty() {
            "(unnamed)".to_owned()
        } else {
            p.display_name.clone()
        };
        let reach = if r.daemon_running {
            reach_summary(p)
        } else {
            "unknown (daemon not running)".to_owned()
        };
        // Nothing marks a device as a control surface; an observer is the
        // kind of peer that hosts no work for this node.
        let reach = if p.trust == "observer" {
            format!("{reach} (observer)")
        } else {
            reach
        };
        // The transport is named when the age is that of its contact.
        let last = match (p.last_seen_secs, &p.last_used) {
            (Some(s), Some(t)) if p.last_used_secs == Some(s) => format!("{} ({t})", ago(s)),
            (Some(s), _) => ago(s),
            (None, _) => "-".into(),
        };
        [
            name,
            p.fingerprint.clone().unwrap_or_else(|| p.peer_id.clone()),
            reach,
            p.picked.clone().unwrap_or_else(|| "-".into()),
            last,
        ]
    }))
    .collect();
    let header = [
        "PEER",
        "FINGERPRINT",
        "TRANSPORT(S) REACHABLE",
        "PICKS",
        "LAST SEEN",
    ];
    let mut w = header.map(str::len);
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            w[i] = w[i].max(cell.chars().count());
        }
    }
    let line = |cells: [&str; 5]| {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i + 1 == cells.len() {
                s.push_str(c);
            } else {
                let _ = write!(s, "{c:<width$}  ", width = w[i]);
            }
        }
        s.trim_end().to_owned()
    };
    let _ = writeln!(out, "{}", line(header));
    for (i, row) in rows.iter().enumerate() {
        let _ = writeln!(
            out,
            "{}",
            line([&row[0], &row[1], &row[2], &row[3], &row[4]])
        );
        if i == 0 {
            continue;
        }
        let p = &r.peers[i - 1];
        if p.route.len() > 1 {
            let _ = writeln!(out, "    route: {}", p.route.join(" -> "));
        }
        if p.overridden {
            let _ = writeln!(out, "    route set by [mesh.overrides]");
        }
        if !p.failed.is_empty() {
            let _ = writeln!(out, "    last try failed: {}", p.failed.join(", "));
        }
        for s in &p.skipped {
            let _ = writeln!(out, "    skipped {s}");
        }
        for (j, h) in p.hints.iter().enumerate() {
            let _ = writeln!(out, "    {} {h}", if j == 0 { "hint:" } else { "     " });
        }
    }
    if r.peers.is_empty() {
        let _ = writeln!(
            out,
            "(no trusted peers — pair one with `entangle pair --print-code`)"
        );
    }
    if !r.daemon_running {
        let _ = writeln!(
            out,
            "\nThe daemon is not running, so reachability is unknown; configured transports: {}.",
            list(&r.transports_configured)
        );
    }
    let _ = writeln!(out, "\nNote: {}.", r.bridging);
    out
}

/// `entangle mesh routes`.
pub async fn run(json: bool, probe: bool, timeout_ms: u64) -> anyhow::Result<()> {
    let store = crate::cmd::peers::open_peer_store()?;
    let peers = store.list();
    let keys: HashMap<String, String> = peers
        .iter()
        .map(|p| (p.peer_id.to_hex(), p.public_key_hex.clone()))
        .collect();
    let client = RpcClient::new(RpcClient::default_socket());
    let own_key = std::fs::read_to_string(crate::config::identity_path())
        .ok()
        .and_then(|pem| entangle_signing::IdentityKeyPair::from_pem(&pem).ok())
        .map(|kp| *kp.public().as_bytes());
    let mut report = match client
        .diag_mesh(DiagMeshParams {
            probe,
            probe_timeout_ms: timeout_ms,
        })
        .await
    {
        Ok(r) => from_diag(&r, &keys),
        Err(RpcError::DaemonNotRunning(_)) => {
            let cfg = entangle_bin::config::load_config(&crate::config::config_path())?;
            let peer_id = own_key.map(|key| PeerId::from_public_key_bytes(&key).to_hex());
            offline(
                crate::config::device_label(),
                peer_id,
                cfg.mesh.transports,
                &peers,
            )
        }
        Err(e) => return Err(e.into()),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    add_local(&mut report, &store.last_seen(now), own_key.as_ref(), now);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_text(&report));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_rpc::methods::{DiagPath, DiagPeer, DiagRoute, DiagTailscale, DiagWorker};

    fn peer(id: &str, name: &str, paths: Vec<(&str, Option<f64>)>, order: &[&str]) -> DiagPeer {
        DiagPeer {
            peer_id: id.into(),
            display_name: name.into(),
            trust: "trusted".into(),
            paths: paths
                .into_iter()
                .map(|(t, rtt)| DiagPath {
                    transport: t.into(),
                    address: Some("10.0.0.9:1".into()),
                    detail: String::new(),
                    rtt_ms: rtt,
                    probe_error: None,
                })
                .collect(),
            route: Some(DiagRoute {
                order: order.iter().map(|s| (*s).to_owned()).collect(),
                skipped: Vec::new(),
                last_used: order.first().map(|s| (*s).to_owned()),
                last_used_secs: order.first().map(|_| 3),
                overridden: false,
                unanswered: Vec::new(),
            }),
            worker: None,
        }
    }

    /// What the daemon says about a peer as a worker, `asked` seconds after
    /// its last question ended.
    fn worker(report: &str, asked: u64) -> DiagWorker {
        DiagWorker {
            report: report.into(),
            question_age_secs: Some(asked),
            ..Default::default()
        }
    }

    /// The route of an observer as the daemon plans it: nothing, with the
    /// transports of its policy skipped.
    fn observer_route(policy: &[&str]) -> DiagRoute {
        DiagRoute {
            skipped: policy
                .iter()
                .map(|t| format!("{t}: the peer is not trusted to run work (peers.toml)"))
                .collect(),
            ..DiagRoute::default()
        }
    }

    fn sample(configured: &[&str], running: &[&str]) -> DiagMeshResult {
        DiagMeshResult {
            local_peer_id: "aa11".into(),
            local_display_name: "alice-laptop".into(),
            transports_configured: configured.iter().map(|s| (*s).to_owned()).collect(),
            transports_active: running.iter().map(|s| (*s).to_owned()).collect(),
            endpoints: Vec::new(),
            tailscale: None,
            peers: vec![
                peer(
                    "bb22",
                    "bob-desktop",
                    vec![("mdns", None), ("iroh", None)],
                    &["local", "iroh"],
                ),
                peer("cc33", "charlie-server", vec![], &[]),
            ],
            untrusted_sightings: 0,
            probed: false,
            peer_store_error: None,
            mdns_name_contested: false,
            local_worker: None,
        }
    }

    #[test]
    fn reachable_transports_pick_and_a_prescriptive_hint() {
        let r = from_diag(
            &sample(&["local", "iroh"], &["local", "iroh"]),
            &HashMap::new(),
        );
        let bob = &r.peers[0];
        // The one contact was over `local`.
        assert_eq!(bob.reachable, ["local"]);
        assert_eq!(bob.configured, ["iroh"]);
        assert_eq!(bob.picked.as_deref(), Some("local"));
        assert!(bob.hints.is_empty());
        let charlie = &r.peers[1];
        assert!(charlie.reachable.is_empty());
        assert!(
            charlie.hints.iter().any(|h| h
                == "if charlie-server uses mesh.tailscale, enable it here: entangle config set \
                    mesh.tailscale.enabled true"),
            "{:?}",
            charlie.hints
        );
        assert!(charlie
            .hints
            .iter()
            .any(|h| h.contains("ask charlie-server")));
        assert!(
            charlie.hints.iter().any(|h| h
                .starts_with("mesh.iroh: add charlie-server's <pubkey-hex>")
                && h.ends_with("pair with charlie-server again if both devices use relays")),
            "{:?}",
            charlie.hints
        );
        assert!(charlie
            .hints
            .iter()
            .any(|h| h.contains("bridging is not supported")));
        let text = render_text(&r);
        for needle in [
            "alice-laptop  (this node)",
            "bob-desktop",
            "local (configured: iroh)",
            "3s ago (local)",
            "charlie-server",
            "NOT REACHABLE",
            "hint: if charlie-server uses mesh.tailscale",
            "Note: transport bridging is not supported",
        ] {
            assert!(text.contains(needle), "missing {needle:?}:\n{text}");
        }
    }

    #[test]
    fn a_probe_counts_only_paths_that_answered_and_a_stopped_tailnet_is_named() {
        let mut d = sample(&["tailscale"], &["tailscale"]);
        d.probed = true;
        d.peers[0] = peer("bb22", "bob", vec![("tailscale", None)], &["tailscale"]);
        d.tailscale = Some(DiagTailscale {
            state: "stopped".into(),
            reason: Some("NeedsLogin".into()),
            since_secs: None,
            since_unix_secs: None,
            transitions: 1,
            candidates: 0,
        });
        let r = from_diag(&d, &HashMap::new());
        assert!(r.peers[0].reachable.is_empty(), "no rtt: not reachable");
        assert!(r.peers[0]
            .hints
            .iter()
            .any(|h| h.contains("the tailnet is stopped") && h.contains("tailscale up")));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["peers"][0]["reachable"], serde_json::json!([]));
        assert!(json["bridging"].as_str().unwrap().contains("deferred"));
    }

    /// A peer sighted over mDNS that the router has no address for (it has
    /// not paired with anybody yet, so it does not listen) is seen but cannot
    /// be sent work. It is not shown as reachable, and the hint names what to
    /// check (spec §6.4: evaluated against actual connectivity).
    #[test]
    fn a_sighting_without_a_route_is_not_reachable() {
        let mut d = sample(&["local"], &["local"]);
        d.peers[0] = peer("bb22", "bob", vec![("mdns", None)], &[]);
        d.peers[0].route = None;
        // The daemon's question had no route either.
        d.peers[0].worker = Some(worker("failed", 2));
        let r = from_diag(&d, &HashMap::new());
        let bob = &r.peers[0];
        assert!(bob.reachable.is_empty(), "{:?}", bob.reachable);
        assert_eq!(bob.seen, ["local"]);
        assert!(
            bob.hints
                .iter()
                .any(|h| h.contains("paired with this node on its side too")),
            "{:?}",
            bob.hints
        );
        let text = render_text(&r);
        assert!(text.contains("NOT REACHABLE (seen: local)"), "{text}");
        assert!(
            text.contains(
                "if bob uses mesh.iroh, enable it here: entangle config set mesh.iroh.enabled true"
            ),
            "{text}"
        );
    }

    /// A `[mesh.overrides]` entry the paths do not satisfy: the router has
    /// no candidate, so the peer is not reachable whatever mDNS or the
    /// address book know, and the override is named with the commands that
    /// show and remove it.
    #[test]
    fn an_override_with_no_candidate_is_not_reachable_and_is_named() {
        let mut d = sample(
            &["local", "iroh", "tailscale"],
            &["local", "iroh", "tailscale"],
        );
        d.peers[0] = peer("bb22", "bob", vec![("mdns", None), ("iroh", None)], &[]);
        if let Some(route) = d.peers[0].route.as_mut() {
            route.overridden = true;
            route.skipped = vec![
                "tailscale: no tailnet candidate".into(),
                "local: not in this peer's [mesh.overrides] entry".into(),
                "iroh: not in this peer's [mesh.overrides] entry".into(),
            ];
        }
        // A question that had no route is no failed try.
        d.peers[0].worker = Some(worker("failed", 2));
        let r = from_diag(&d, &HashMap::new());
        let bob = &r.peers[0];
        assert!(bob.reachable.is_empty(), "{:?}", bob.reachable);
        assert!(bob.failed.is_empty());
        assert!(!bob.hints.iter().any(|h| h.contains("got no answer")));
        assert_eq!(bob.seen, ["local", "iroh"]);
        assert!(bob.overridden);
        assert!(
            bob.hints.iter().any(|h| h.contains("[mesh.overrides]")
                && h.contains("entangle config unset mesh.overrides.bb22")),
            "{:?}",
            bob.hints
        );
        let text = render_text(&r);
        assert!(text.contains("NOT REACHABLE (seen: local, iroh)"), "{text}");
        assert!(text.contains("route set by [mesh.overrides]"), "{text}");
        assert_eq!(
            serde_json::to_value(&r).unwrap()["peers"][0]["overridden"],
            serde_json::json!(true)
        );
    }

    /// Without a probe, a path is reachable only after a recent contact over
    /// its transport, and not at all when the last question got no answer.
    #[test]
    fn a_path_without_contact_is_configured_not_reachable() {
        let mut d = sample(&["iroh"], &["iroh"]);
        d.peers[0] = peer("bb22", "bob", vec![("iroh", None)], &["iroh"]);
        for (last_used, secs, fresh) in [
            (None, None, false),
            (Some("local"), Some(1), false),
            (Some("iroh"), Some(CONTACT_FRESH_SECS + 1), false),
            (Some("iroh"), Some(CONTACT_FRESH_SECS), true),
        ] {
            let route = d.peers[0].route.as_mut().unwrap();
            route.last_used = last_used.map(str::to_owned);
            route.last_used_secs = secs;
            let r = from_diag(&d, &HashMap::new());
            let bob = &r.peers[0];
            let text = render_text(&r);
            if fresh {
                assert_eq!(bob.reachable, ["iroh"], "{last_used:?} {secs:?}");
                assert!(bob.configured.is_empty() && bob.hints.is_empty());
            } else {
                assert!(bob.reachable.is_empty(), "{last_used:?} {secs:?}");
                assert_eq!(bob.configured, ["iroh"]);
                assert!(text.contains("configured: iroh (no contact)"), "{text}");
                assert!(text.contains("mesh routes --probe"), "{text}");
            }
        }
        // A sighting is passive: no contact either.
        d.peers[0] = peer("bb22", "bob", vec![("mdns", None)], &["local"]);
        d.peers[0].route.as_mut().unwrap().last_used = None;
        assert_eq!(
            from_diag(&d, &HashMap::new()).peers[0].configured,
            ["local"]
        );
        // The last question got no answer: neither reachable nor configured.
        d.peers[0] = peer("bb22", "bob", vec![("iroh", None)], &["iroh"]);
        d.peers[0].worker = Some(worker("failed", 0));
        d.peers[0].route.as_mut().unwrap().last_used_secs = Some(30);
        let r = from_diag(&d, &HashMap::new());
        let bob = &r.peers[0];
        assert_eq!(bob.failed, ["iroh"]);
        assert!(bob.reachable.is_empty() && bob.configured.is_empty());
        assert!(render_text(&r).contains("NOT REACHABLE (last try failed)"));
        // A probe that answered is a contact.
        d.probed = true;
        d.peers[0] = peer("bb22", "bob", vec![("iroh", Some(2.0))], &["iroh"]);
        d.peers[0].route.as_mut().unwrap().last_used = None;
        let r = from_diag(&d, &HashMap::new());
        assert_eq!(r.peers[0].reachable, ["iroh"]);
    }

    /// A failed question hides paths only while nothing was answered after
    /// it, and does not ask for an address that is already there.
    #[test]
    fn a_newer_answer_outweighs_a_failed_question() {
        let mut d = sample(&["iroh", "tailscale"], &["iroh", "tailscale"]);
        d.peers[0] = peer("bb22", "bob", vec![("iroh", None)], &["iroh"]);
        d.peers[0].worker = Some(worker("failed", 10));
        for (used, failed) in [(1, false), (10, false), (11, false), (12, true)] {
            d.peers[0].route.as_mut().unwrap().last_used_secs = Some(used);
            let bob = from_diag(&d, &HashMap::new()).peers.remove(0);
            assert_eq!(!bob.failed.is_empty(), failed, "used {used}s ago");
            assert_eq!(bob.reachable.is_empty(), failed, "used {used}s ago");
            if failed {
                assert!(bob.hints.iter().any(|h| h.contains("got no answer")));
                assert!(
                    !bob.hints.iter().any(|h| h.contains("<pubkey-hex>")),
                    "{:?}",
                    bob.hints
                );
                assert!(bob.hints.iter().any(|h| h.contains("is its address")));
            }
        }
    }

    /// A try that got no answer counts against its own transport: one that
    /// was not tried keeps what is known about it.
    #[test]
    fn a_failed_try_hides_only_the_transport_it_used() {
        let mut d = sample(
            &["local", "iroh", "tailscale"],
            &["local", "iroh", "tailscale"],
        );
        let paths = vec![("mdns", None), ("iroh", None), ("tailscale", None)];
        d.peers[0] = peer("bb22", "bob", paths, &["iroh", "local", "tailscale"]);
        d.peers[0].worker = Some(worker("failed", 10));
        let route = d.peers[0].route.as_mut().unwrap();
        // The last answer, over iroh, is older than the failed question.
        route.last_used_secs = Some(30);
        route.unanswered = vec!["iroh".into()];
        let r = from_diag(&d, &HashMap::new());
        let bob = &r.peers[0];
        assert_eq!(bob.failed, ["iroh"]);
        // The tailnet candidate answered discovery.
        assert_eq!(bob.reachable, ["tailscale"]);
        assert_eq!(bob.configured, ["local"]);
        let text = render_text(&r);
        assert!(text.contains("tailscale (configured: local)"), "{text}");
        assert!(text.contains("last try failed: iroh"), "{text}");

        // The same when the daemon's question itself went through.
        d.peers[0].worker = Some(worker("current", 10));
        let bob = from_diag(&d, &HashMap::new()).peers.remove(0);
        assert_eq!(bob.failed, ["iroh"]);
        assert_eq!(bob.reachable, ["tailscale"]);

        // Nothing left to use: the peer is not reachable.
        d.peers[0] = peer("bb22", "bob", vec![("iroh", None)], &["iroh"]);
        d.peers[0].route.as_mut().unwrap().unanswered = vec!["iroh".into()];
        let r = from_diag(&d, &HashMap::new());
        let bob = &r.peers[0];
        assert!(bob.reachable.is_empty() && bob.configured.is_empty());
        let text = render_text(&r);
        assert!(text.contains("NOT REACHABLE (last try failed)"), "{text}");
        assert!(text.contains("over mesh.iroh got no answer"), "{text}");

        // A probe tries the path now, and that is what counts.
        d.probed = true;
        d.peers[0].paths[0].rtt_ms = Some(2.0);
        let bob = from_diag(&d, &HashMap::new()).peers.remove(0);
        assert_eq!(bob.reachable, ["iroh"]);
        assert!(bob.failed.is_empty());
    }

    /// A peer that turns this node down is not reachable, whether the daemon
    /// recorded its answer or not.
    #[test]
    fn a_peer_that_refuses_this_node_is_named() {
        let mut d = sample(&["iroh"], &["iroh"]);
        for (report, why) in [
            ("not-authorized", "does not accept work from this node"),
            ("other-version", "another protocol version"),
        ] {
            for used in [None, Some(3)] {
                d.peers[0] = peer("bb22", "bob", vec![("iroh", None)], &["iroh"]);
                d.peers[0].route.as_mut().unwrap().last_used_secs = used;
                d.peers[0].worker = Some(worker(report, 60));
                let r = from_diag(&d, &HashMap::new());
                let bob = &r.peers[0];
                assert!(bob.reachable.is_empty() && bob.configured.is_empty());
                let text = render_text(&r);
                assert!(text.contains("NOT REACHABLE (that peer"), "{text}");
                assert!(text.contains(why), "{report}: {text}");
                assert!(text.contains("mesh routes --probe"), "{text}");
                assert!(
                    !bob.hints.iter().any(|h| h.contains("enable it here")),
                    "{:?}",
                    bob.hints
                );
            }
        }
        // The same from a probe that was refused; the report is older.
        d.probed = true;
        for (rtt, error, why) in [
            (
                Some(2.0),
                "reached, but that peer does not trust this node (NotAuthorized)",
                NOT_ACCEPTED,
            ),
            (
                Some(2.0),
                "ENTANGLE-E0320: peer bb22 refused this node: it does not trust this node",
                NOT_ACCEPTED,
            ),
            (
                None,
                "ENTANGLE-E0330: unsupported scheduler wire version 2",
                OTHER_VERSION,
            ),
            (
                Some(2.0),
                "reached; peer answered malformed-request",
                REFUSED,
            ),
        ] {
            d.peers[0] = peer("bb22", "bob", vec![("iroh", rtt)], &["iroh"]);
            d.peers[0].paths[0].probe_error = Some(error.into());
            let r = from_diag(&d, &HashMap::new());
            assert_eq!(r.peers[0].refusal.as_deref(), Some(why), "{error}");
            assert!(r.peers[0].reachable.is_empty(), "{error}");
        }
        // A probe that was answered outweighs what the daemon heard before.
        d.peers[0] = peer("bb22", "bob", vec![("iroh", Some(2.0))], &["iroh"]);
        d.peers[0].worker = Some(worker("not-authorized", 60));
        let r = from_diag(&d, &HashMap::new());
        assert_eq!(r.peers[0].reachable, ["iroh"]);
        assert_eq!(r.peers[0].refusal, None);
    }

    #[test]
    fn an_observer_is_judged_without_a_route() {
        let mut d = sample(&["iroh", "local"], &["iroh", "local"]);
        d.peers[0] = peer("bb22", "bob", vec![("iroh", None)], &[]);
        d.peers[0].trust = "observer".into();
        d.peers[0].route = Some(observer_route(&["local", "tailscale", "iroh"]));
        // Left from before it became an observer.
        d.peers[0].worker = Some(worker("not-authorized", 600));
        let r = from_diag(&d, &HashMap::new());
        assert_eq!(r.peers[0].configured, ["iroh"], "{:?}", r.peers[0]);
        assert!(!r.peers[0]
            .hints
            .iter()
            .any(|h| h.contains("enable it here")));

        d.probed = true;
        d.peers[0].paths[0].rtt_ms = Some(2.0);
        let r = from_diag(&d, &HashMap::new());
        assert_eq!(r.peers[0].reachable, ["iroh"]);
        assert_eq!(r.peers[0].last_seen_secs, Some(0));
        assert!(r.peers[0].hints.is_empty());
        assert!(render_text(&r).contains("iroh (observer)"));

        // An override that leaves the transport out still counts.
        let route = d.peers[0].route.as_mut().unwrap();
        *route = observer_route(&["local"]);
        route.overridden = true;
        let r = from_diag(&d, &HashMap::new());
        assert!(r.peers[0].reachable.is_empty());
        assert_eq!(r.peers[0].seen, ["iroh"]);

        // And so does a transport that is not running.
        d.peers[0].route = Some(observer_route(&["local", "tailscale", "iroh"]));
        d.transports_active = vec!["local".into()];
        assert_eq!(from_diag(&d, &HashMap::new()).peers[0].seen, ["iroh"]);
    }

    /// The daemon's own report about an observer: its router admits executors
    /// only, so it plans no route for one.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_observer_of_a_running_daemon_is_reachable_when_it_answers() {
        use entangle_bin::mesh::{build_router, RouterInputs};
        use entangle_bin::state::{DaemonState, MeshDiagSources};
        use entangle_mesh_iroh::{
            IrohPeer, MeshIroh, MeshIrohConfig, MeshTransport, ALPN_SCHEDULER,
        };
        use entangle_runtime::{Kernel, KernelConfig};
        use entangle_scheduler::{
            CapabilityGate, Dispatcher, PeerDirectory, RemoteDispatch, RemoteTaskServer,
            StaticAllowlist, WorkerPool,
        };
        use entangle_signing::{IdentityKeyPair, Keyring};
        use std::sync::Arc;
        use std::time::Duration;

        let loopback = || MeshIrohConfig {
            alpn: ALPN_SCHEDULER.to_vec(),
            ..MeshIrohConfig::loopback()
        };
        let kernel = || Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).unwrap());
        let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
        let a = Arc::new(MeshIroh::start(loopback(), &id_a).await.unwrap());
        let b = Arc::new(MeshIroh::start(loopback(), &id_b).await.unwrap());
        let server = RemoteTaskServer::new(
            kernel(),
            Arc::new(StaticAllowlist::new().allow(a.local_peer_id())),
            Arc::new(CapabilityGate::new(&b.local_public_key()).unwrap()),
        );
        tokio::spawn(entangle_scheduler::serve_tasks(
            Arc::clone(&b),
            Arc::new(server),
        ));

        let peers = entangle_peers::PeerStore::new();
        let mut observer = entangle_peers::TrustedPeer::new(
            b.local_peer_id(),
            hex::encode(b.local_public_key()),
            "bob".into(),
        );
        observer.trust = entangle_peers::TrustLevel::Observer;
        peers.add(observer).unwrap();
        let directory = PeerDirectory::new();
        let addr = b.local_addrs().into_iter().find(|x| x.ip().is_loopback());
        directory.insert(IrohPeer::new(b.local_public_key(), addr.unwrap()));
        let router = build_router(
            a.local_peer_id(),
            RouterInputs {
                iroh: Some(Arc::clone(&a)),
                iroh_directory: Some(directory.clone()),
                allowlist: Some(Arc::new(entangle_bin::remote::PeerStoreAllowlist::new(
                    peers.clone(),
                ))),
                ..RouterInputs::default()
            },
        )
        .unwrap();
        let pool = WorkerPool::new();
        let dispatcher = Dispatcher::new(pool.clone(), kernel(), a.local_peer_id())
            .with_remote(Arc::new(RemoteDispatch::with_router(Arc::new(router))));
        let state = DaemonState::new(
            kernel(),
            Arc::new(dispatcher),
            pool,
            peers,
            id_a,
            "alice".into(),
        )
        .with_diag(MeshDiagSources {
            configured_transports: vec!["iroh".into()],
            iroh: Arc::clone(&a).into(),
            iroh_directory: Some(directory),
            tailscale: Default::default(),
            metrics_listen: None,
            node: None,
        });

        for (probe, cell) in [
            (false, "configured: iroh (no contact) (observer)"),
            (true, "iroh (observer)"),
        ] {
            let d = entangle_bin::diag::mesh_report(&state, probe, Duration::from_secs(10)).await;
            assert!(d.peers[0].route.as_ref().unwrap().order.is_empty());
            let r = from_diag(&d, &HashMap::new());
            let text = render_text(&r);
            assert!(text.contains(cell), "probe {probe}: {text}");
            assert!(!text.contains("NOT REACHABLE"), "{text}");
            assert!(!text.contains("enable it here"), "{text}");
        }
    }

    #[test]
    fn last_seen_this_nodes_fingerprint_and_observers_are_shown() {
        let key = [7u8; 32];
        let peer_key = [8u8; 32];
        let id = PeerId::from_public_key_bytes(&peer_key);
        let stored = HashMap::from([(id, 1_000)]);
        let mut d = sample(&["tailscale"], &["tailscale"]);
        d.local_peer_id = PeerId::from_public_key_bytes(&key).to_hex();
        d.peers = vec![peer(&id.to_hex(), "bob", vec![("tailscale", None)], &[])];
        d.peers[0].trust = "observer".into();
        d.peers[0].route = None;

        // Only the stored time is known.
        let mut r = from_diag(&d, &HashMap::new());
        add_local(&mut r, &stored, Some(&key), 1_000 + 12 * 60);
        assert_eq!(r.peers[0].last_seen_secs, Some(720));
        let own = entangle_pairing::ShortFingerprint::from_public_key(&key).to_string();
        assert_eq!(r.fingerprint.as_deref(), Some(own.as_str()));
        let text = render_text(&r);
        for needle in ["LAST SEEN", "12m ago", "(observer)", own.as_str()] {
            assert!(text.contains(needle), "missing {needle:?}:\n{text}");
        }

        // A report that is newer than the stored time counts; a key of
        // another node is not shown as this node's.
        d.peers[0].worker = Some(DiagWorker {
            report: "current".into(),
            report_age_secs: Some(4),
            ..Default::default()
        });
        let mut r = from_diag(&d, &HashMap::new());
        add_local(&mut r, &stored, Some(&peer_key), 2_000);
        assert_eq!(r.peers[0].last_seen_secs, Some(4));
        assert_eq!(r.fingerprint, None);
    }

    #[test]
    fn configured_but_not_running_is_reported_as_such() {
        let r = from_diag(
            &sample(&["local", "tailscale"], &["local"]),
            &HashMap::new(),
        );
        assert!(r.peers[1]
            .hints
            .iter()
            .any(|h| h.contains("mesh.tailscale is configured but not running")));
    }
}
