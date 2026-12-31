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

use entangle_rpc::methods::{DiagMeshParams, DiagMeshResult};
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
    /// Seconds since this node last heard from it: an answered request, its
    /// capability report, or `last_seen_at` in `peers.toml`.
    pub last_seen_secs: Option<u64>,
    /// This node's transports that know a path to it **and** that the
    /// router would use for it (`local`, `iroh`, `tailscale`); with
    /// `--probe`, only those that answered. Without it, a transport counts
    /// only with an answered request over it in the last
    /// [`CONTACT_FRESH_SECS`]; a tailnet candidate answered discovery and
    /// counts as it is.
    pub reachable: Vec<String>,
    /// Transports the router would use for a path (address book, mDNS
    /// sighting) without a recent contact: configured, not known to work.
    pub configured: Vec<String>,
    /// Whether the last question the daemon asked this peer got no answer.
    /// No path is reachable or configured then (not set with `--probe`).
    pub last_try_failed: bool,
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
fn hints_for(
    name: &str,
    peer_id: &str,
    overridden: bool,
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
    if has(running, "local") {
        out.push(format!(
            "mesh.local: is {name} on this LAN, running entangled, with mDNS allowed, and paired \
             with this node on its side too?"
        ));
    }
    if has(running, "iroh") {
        out.push(format!(
            "mesh.iroh: add {name}'s <pubkey-hex>@host:port address to [scheduler] peers \
             (`entangle config get scheduler.peers`, then `entangle config set scheduler.peers \
             <list>`)"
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

/// Build the report from the daemon's `diag/mesh` answer. `keys` maps peer
/// id to public key (from `peers.toml`), for the fingerprints.
pub fn from_diag(r: &DiagMeshResult, keys: &HashMap<String, String>) -> RoutesReport {
    let tailnet = r.tailscale.as_ref().map(|t| t.state.as_str());
    let peers = r
        .peers
        .iter()
        .map(|p| {
            // Reachable means the router would use it (spec §6.4: evaluated
            // against actual connectivity), not just that a path is known:
            // with no router (no route plan) nothing carries work to the
            // peer, and a transport outside its plan (an override, a down
            // link) is only "seen".
            let usable = |t: &str| {
                p.route
                    .as_ref()
                    .is_some_and(|plan| plan.order.iter().any(|o| o == t))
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
            // A later probe says more than the daemon's own last question.
            let last_try_failed =
                !r.probed && p.worker.as_ref().is_some_and(|w| w.report == "failed");
            for path in &p.paths {
                let t = if path.transport == "mdns" {
                    "local"
                } else {
                    path.transport.as_str()
                };
                let answered = !r.probed || (path.rtt_ms.is_some() && path.probe_error.is_none());
                if !answered || (last_try_failed && usable(t)) {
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
            let hints = if !reachable.is_empty() {
                Vec::new()
            } else if last_try_failed {
                let mut hints = vec![format!(
                    "the last question to {name} got no answer: `entangle mesh routes --probe` \
                     tries every path now"
                )];
                hints.extend(hints_for(
                    &name,
                    &p.peer_id,
                    overridden,
                    &r.transports_configured,
                    &r.transports_active,
                    tailnet,
                ));
                hints
            } else if !configured.is_empty() {
                vec![format!(
                    "no contact with {name} over mesh.{} in the last {CONTACT_FRESH_SECS}s: \
                     `entangle mesh routes --probe` tries it now",
                    configured.join(", mesh.")
                )]
            } else {
                hints_for(
                    &name,
                    &p.peer_id,
                    overridden,
                    &r.transports_configured,
                    &r.transports_active,
                    tailnet,
                )
            };
            // The record of the router and the age of the report are both
            // times at which the peer answered.
            let report_age = p.worker.as_ref().and_then(|w| w.report_age_secs);
            let last_seen_secs = [route.last_used_secs, report_age]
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
                last_try_failed,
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
                hints_for(&p.display_name, &id, false, &configured, &[], None)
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
                last_try_failed: false,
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

/// Add what only this side has: `last_seen_at` of `peers.toml`, which
/// outlives a restart of the daemon, and the fingerprint of this node's key
/// (only when the key belongs to the node the report is about). `now` is in
/// Unix seconds.
pub fn add_local(
    report: &mut RoutesReport,
    peers: &[entangle_peers::TrustedPeer],
    own_key: Option<&[u8; 32]>,
    now: u64,
) {
    report.fingerprint = own_key
        .filter(|key| {
            report.peer_id.as_deref() == Some(&*PeerId::from_public_key_bytes(key).to_hex())
        })
        .map(|key| entangle_pairing::ShortFingerprint::from_public_key(key).to_string());
    for row in &mut report.peers {
        let stored = peers
            .iter()
            .find(|p| p.peer_id.to_hex() == row.peer_id)
            .and_then(|p| p.last_seen_at)
            .map(|at| now.saturating_sub(at));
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
    } else if p.last_try_failed {
        "NOT REACHABLE (last try failed)".to_owned()
    } else if !p.configured.is_empty() {
        format!("configured: {} (no contact)", p.configured.join(", "))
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
    add_local(&mut report, &peers, own_key.as_ref(), now);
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
    use entangle_rpc::methods::{DiagPath, DiagPeer, DiagRoute, DiagTailscale};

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
                last_used_secs: Some(3),
                overridden: false,
            }),
            worker: None,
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
        let r = from_diag(&d, &HashMap::new());
        let bob = &r.peers[0];
        assert!(bob.reachable.is_empty(), "{:?}", bob.reachable);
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
        d.peers[0].worker = Some(entangle_rpc::methods::DiagWorker {
            report: "failed".into(),
            ..Default::default()
        });
        let r = from_diag(&d, &HashMap::new());
        let bob = &r.peers[0];
        assert!(bob.last_try_failed && bob.reachable.is_empty() && bob.configured.is_empty());
        assert!(render_text(&r).contains("NOT REACHABLE (last try failed)"));
        // A probe that answered is a contact.
        d.probed = true;
        d.peers[0] = peer("bb22", "bob", vec![("iroh", Some(2.0))], &["iroh"]);
        d.peers[0].route.as_mut().unwrap().last_used = None;
        let r = from_diag(&d, &HashMap::new());
        assert_eq!(r.peers[0].reachable, ["iroh"]);
    }

    #[test]
    fn last_seen_this_nodes_fingerprint_and_observers_are_shown() {
        let key = [7u8; 32];
        let peer_key = [8u8; 32];
        let id = PeerId::from_public_key_bytes(&peer_key);
        let mut stored =
            entangle_peers::TrustedPeer::new(id, hex::encode(peer_key), "bob".to_owned());
        stored.last_seen_at = Some(1_000);
        let mut d = sample(&["tailscale"], &["tailscale"]);
        d.local_peer_id = PeerId::from_public_key_bytes(&key).to_hex();
        d.peers = vec![peer(&id.to_hex(), "bob", vec![("tailscale", None)], &[])];
        d.peers[0].trust = "observer".into();
        d.peers[0].route = None;

        // Only the stored time is known.
        let mut r = from_diag(&d, &HashMap::new());
        add_local(&mut r, &[stored.clone()], Some(&key), 1_000 + 12 * 60);
        assert_eq!(r.peers[0].last_seen_secs, Some(720));
        let own = entangle_pairing::ShortFingerprint::from_public_key(&key).to_string();
        assert_eq!(r.fingerprint.as_deref(), Some(own.as_str()));
        let text = render_text(&r);
        for needle in ["LAST SEEN", "12m ago", "(observer)", own.as_str()] {
            assert!(text.contains(needle), "missing {needle:?}:\n{text}");
        }

        // A report that is newer than the stored time counts; a key of
        // another node is not shown as this node's.
        d.peers[0].worker = Some(entangle_rpc::methods::DiagWorker {
            report: "current".into(),
            report_age_secs: Some(4),
            ..Default::default()
        });
        let mut r = from_diag(&d, &HashMap::new());
        add_local(&mut r, &[stored], Some(&peer_key), 2_000);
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
