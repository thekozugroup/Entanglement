//! `entangle diag` — operator triage reports (spec §9.6).
//!
//! `entangle diag mesh` asks the running daemon for its view of the mesh:
//! configured and running transports, the addresses it can be reached at, the
//! tailnet state, and for every trusted peer each path a transport knows.
//! `--probe` additionally measures a round trip to each trusted peer.
//!
//! `entangle diag pair` needs no daemon: it checks what `entangle pair` can
//! use on this host (spec §6.3 "No reachability … suggests `entangle diag
//! pair`") — mDNS browsing, a QUIC endpoint and its relay setting, the
//! tailnet, the configured transports — and shows the last pairing
//! attempts.

use clap::{Args, Subcommand};
use entangle_rpc::methods::{DiagMeshParams, DiagMeshResult, DiagWorker};
use entangle_rpc::{Client as RpcClient, RpcError};
use std::fmt::Write as _;

use crate::cmd::logs::escape_controls;
use crate::daemon_not_running_error;

/// Arguments for the `diag` top-level subcommand.
#[derive(Args)]
pub struct DiagArgs {
    #[command(subcommand)]
    pub cmd: DiagCmd,
}

/// `entangle diag` subcommands.
#[derive(Subcommand)]
pub enum DiagCmd {
    /// Mesh triage: transports, local endpoints, trusted peers and how each is reachable.
    Mesh {
        /// Emit machine-readable JSON instead of the text report.
        #[arg(long)]
        json: bool,
        /// Measure a round trip to each trusted peer through the daemon.
        #[arg(long)]
        probe: bool,
        /// Per-peer probe timeout in milliseconds.
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
    /// What pairing can use on this host: mDNS, QUIC endpoint and relay,
    /// tailnet, configured transports, and the last pairing attempts.
    Pair {
        /// Emit machine-readable JSON instead of the text report.
        #[arg(long)]
        json: bool,
        /// Seconds to browse mDNS for devices in pairing mode.
        #[arg(long, default_value_t = 2)]
        mdns_secs: u64,
        /// Skip the mDNS check.
        #[arg(long)]
        no_mdns: bool,
        /// Bind the test QUIC endpoint here (default 0.0.0.0:0, as `entangle pair`).
        #[arg(long, value_name = "ADDR")]
        bind: Option<String>,
    },
}

pub async fn run(args: DiagArgs) -> anyhow::Result<()> {
    match args.cmd {
        DiagCmd::Mesh {
            json,
            probe,
            timeout_ms,
        } => mesh(json, probe, timeout_ms).await,
        DiagCmd::Pair {
            json,
            mdns_secs,
            no_mdns,
            bind,
        } => crate::cmd::diagpair::run(json, mdns_secs, no_mdns, bind.as_deref()).await,
    }
}

async fn mesh(json: bool, probe: bool, timeout_ms: u64) -> anyhow::Result<()> {
    let client = RpcClient::new(RpcClient::default_socket());
    let report = match client
        .diag_mesh(DiagMeshParams {
            probe,
            probe_timeout_ms: timeout_ms,
        })
        .await
    {
        Ok(r) => r,
        Err(RpcError::DaemonNotRunning(_)) => return Err(daemon_not_running_error()),
        Err(e) => return Err(e.into()),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_text(&report));
    }
    Ok(())
}

/// Render the report for a terminal.
pub fn render_text(r: &DiagMeshResult) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "Mesh diagnostics for {} ({})",
        r.local_display_name, r.local_peer_id
    );

    let list = |v: &[String]| {
        if v.is_empty() {
            "(none)".to_owned()
        } else {
            v.join(", ")
        }
    };
    let _ = writeln!(out, "\nTransports");
    let _ = writeln!(out, "  configured: {}", list(&r.transports_configured));
    let _ = writeln!(out, "  running:    {}", list(&r.transports_active));
    for t in &r.transports_configured {
        let running = r.transports_active.iter().any(|a| a == t);
        if !running {
            let _ = writeln!(
                out,
                "  ! {t} is configured but not running (see the daemon log for why)"
            );
        }
    }

    if r.mdns_name_contested {
        let _ = writeln!(
            out,
            "  ! another host on the LAN answers for this node's mDNS name, so peers do not find \
             this node over mesh.local; the daemon tries to take the name back"
        );
    }

    let _ = writeln!(out, "\nLocal endpoints");
    if r.endpoints.is_empty() {
        let _ = writeln!(out, "  (none)");
    }
    for e in &r.endpoints {
        let _ = writeln!(out, "  {:<10}  {}", e.transport, e.address);
    }

    if let Some(ts) = &r.tailscale {
        let _ = write!(out, "\nTailscale\n  state: {}", ts.state);
        let since = ts.since_unix_secs.map(|s| {
            let at = crate::cmd::logs::format_timestamp(s.saturating_mul(1000));
            format!("since: {}", at.replace(".000Z", "Z"))
        });
        let reason = ts.reason.as_ref().map(|reason| match since {
            Some(_) => format!("reason: {reason}"),
            None => reason.clone(),
        });
        let detail: Vec<String> = [since, reason].into_iter().flatten().collect();
        if !detail.is_empty() {
            let _ = write!(out, " ({})", detail.join(", "));
        }
        if let Some(secs) = ts.since_secs {
            let _ = write!(out, ", for {secs}s");
        }
        let _ = writeln!(
            out,
            "; {} transition(s); {} peer candidate(s)",
            ts.transitions, ts.candidates
        );
        if ts.state != "active" {
            let _ = writeln!(
                out,
                "  ! the tailnet is not active, so no peer is reachable over mesh.tailscale"
            );
        }
    }

    if let Some(worker) = &r.local_worker {
        let _ = writeln!(out, "\nThis node");
        write_worker(&mut out, worker);
    }

    let _ = writeln!(out, "\nTrusted peers ({})", r.peers.len());
    if let Some(why) = &r.peer_store_error {
        let _ = writeln!(out, "  ! every peer is refused: {why}");
    } else if r.peers.is_empty() {
        let _ = writeln!(out, "  (none) — pair a device with `entangle pair`");
    }
    // The rule of `mesh routes`: a path alone does not make a peer reachable.
    let routes = crate::cmd::routes::from_diag(r, &Default::default());
    for (p, row) in r.peers.iter().zip(&routes.peers) {
        let name = if p.display_name.is_empty() {
            "(unnamed)"
        } else {
            &p.display_name
        };
        let _ = writeln!(out, "  {name}  {}  [{}]", p.peer_id, p.trust);
        if p.paths.is_empty() {
            let _ = writeln!(
                out,
                "    no path: no transport currently knows how to reach this peer"
            );
            let _ = writeln!(out, "    {}", hint_for_unreachable(r));
        }
        if !p.paths.is_empty() {
            let reach = crate::cmd::routes::reach_summary(row);
            let _ = writeln!(out, "    reachability: {reach}");
        }
        for path in &p.paths {
            let addr = path.address.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "    {:<9}  {addr:<24}  {}",
                path.transport, path.detail
            );
            // The error can quote the words with which the peer hung up.
            match (path.rtt_ms, &path.probe_error) {
                (Some(ms), None) => {
                    let _ = write!(out, "  rtt {ms:.1} ms");
                }
                (Some(ms), Some(why)) => {
                    let _ = write!(out, "  rtt {ms:.1} ms, but: {}", escape_controls(why));
                }
                (None, Some(why)) => {
                    let _ = write!(out, "  probe failed: {}", escape_controls(why));
                }
                (None, None) => {}
            }
            let _ = writeln!(out);
        }
        if let Some(route) = &p.route {
            let order = if route.order.is_empty() {
                "none (no usable transport)".to_owned()
            } else {
                route.order.join(" -> ")
            };
            let _ = write!(out, "    route: {order}");
            if route.overridden {
                let _ = write!(out, "  [mesh.overrides]");
            }
            match (&route.last_used, route.last_used_secs) {
                (Some(t), Some(secs)) => {
                    let _ = write!(out, "  (last used: {t}, {secs}s ago)");
                }
                (Some(t), None) => {
                    let _ = write!(out, "  (last used: {t})");
                }
                _ => {}
            }
            let _ = writeln!(out);
            for skip in &route.skipped {
                let _ = writeln!(out, "      skipped {skip}");
            }
        }
        if let Some(worker) = &p.worker {
            write_worker(&mut out, worker);
        }
    }
    if r.probed {
        let reachable = r
            .peers
            .iter()
            .filter(|p| {
                p.paths
                    .iter()
                    .any(|x| x.rtt_ms.is_some() && x.probe_error.is_none())
            })
            .count();
        let _ = writeln!(
            out,
            "\nProbe: {reachable} of {} trusted peer(s) answered",
            r.peers.len()
        );
    }
    if r.untrusted_sightings > 0 {
        let _ = writeln!(
            out,
            "\n{} untrusted mDNS sighting(s) (see `entangle mesh peers`)",
            r.untrusted_sightings
        );
    }
    out
}

/// The most plugins listed for one node. `--json` has all of them.
const LISTED_PLUGINS: usize = 8;

/// A node as a place for tasks.
fn write_worker(out: &mut String, w: &DiagWorker) {
    let _ = write!(out, "    worker: {} core(s)", w.cpu_cores);
    if w.memory_bytes > 0 {
        let gib = w.memory_bytes as f64 / f64::from(1u32 << 30);
        let _ = write!(out, ", {gib:.1} GiB");
    }
    if let Some(gpu) = &w.gpu {
        let _ = write!(out, ", GPU {gpu}");
    }
    if let Some(npu) = &w.npu {
        let _ = write!(out, ", NPU {npu}");
    }
    let _ = write!(
        out,
        "; {} task slot(s), {} running, {} of them from this node; cost {}",
        w.task_slots, w.running_tasks, w.reserved, w.cost
    );
    let known = match w.source.as_str() {
        "local" => String::new(),
        "report" => format!(
            "; reported {}s ago{}",
            w.report_age_secs.unwrap_or_default(),
            if w.report == "current" {
                String::new()
            } else {
                format!(" (last question: {})", w.report)
            }
        ),
        "mdns" => format!("; as announced over mDNS (report: {})", w.report),
        _ => format!("; hardware not known, assumed (report: {})", w.report),
    };
    let _ = writeln!(out, "{known}");
    if !w.plugins.is_empty() {
        let more = w.plugins.len().saturating_sub(LISTED_PLUGINS) + w.plugins_omitted as usize;
        let listed = w.plugins[..w.plugins.len().min(LISTED_PLUGINS)].join(", ");
        let _ = write!(out, "      plugins: {listed}");
        if more > 0 {
            let _ = write!(out, ", and {more} more");
        }
        let _ = writeln!(out);
    }
}

/// What to try when a trusted peer has no known path.
fn hint_for_unreachable(r: &DiagMeshResult) -> String {
    let has = |t: &str| r.transports_configured.iter().any(|x| x == t);
    let mut tips = Vec::new();
    if !has("local") && !has("iroh") && !has("tailscale") {
        tips.push("no transport is configured: set [mesh] transports".to_owned());
    }
    if has("local") {
        tips.push("is the peer on the same LAN with mDNS allowed?".to_owned());
    }
    if has("iroh") {
        // Pairing stores an address only if it names a relay.
        tips.push(
            "add its address under [scheduler] peers, or pair with it again if both devices \
             use relays"
                .to_owned(),
        );
    }
    if has("tailscale") {
        tips.push("is it online in the tailnet and running entangled?".to_owned());
    }
    format!("hint: {}", tips.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_rpc::methods::{DiagEndpoint, DiagPath, DiagPeer, DiagRoute, DiagTailscale};

    fn sample() -> DiagMeshResult {
        DiagMeshResult {
            local_peer_id: "aa11".into(),
            local_display_name: "laptop".into(),
            transports_configured: vec!["local".into(), "iroh".into(), "tailscale".into()],
            transports_active: vec!["local".into(), "iroh".into()],
            endpoints: vec![DiagEndpoint {
                transport: "iroh".into(),
                address: "10.0.0.2:41641".into(),
            }],
            tailscale: Some(DiagTailscale {
                state: "stopped".into(),
                reason: Some("NeedsLogin".into()),
                since_secs: Some(12),
                since_unix_secs: Some(1_793_807_794),
                transitions: 2,
                candidates: 0,
            }),
            peers: vec![
                DiagPeer {
                    peer_id: "bb22".into(),
                    display_name: "desk".into(),
                    trust: "trusted".into(),
                    paths: vec![DiagPath {
                        transport: "iroh".into(),
                        address: Some("10.0.0.9:41641".into()),
                        detail: "address book".into(),
                        rtt_ms: Some(4.25),
                        probe_error: None,
                    }],
                    route: Some(DiagRoute {
                        order: vec!["iroh".into()],
                        skipped: vec!["tailscale: tailnet stopped (NeedsLogin)".into()],
                        last_used: Some("iroh".into()),
                        last_used_secs: Some(3),
                        unanswered: Vec::new(),
                        overridden: false,
                    }),
                    worker: Some(DiagWorker {
                        source: "report".into(),
                        report: "current".into(),
                        question_age_secs: Some(12),
                        report_age_secs: Some(12),
                        cpu_cores: 8.0,
                        memory_bytes: 16 << 30,
                        gpu: Some("cuda, 8.0 GiB".into()),
                        npu: None,
                        cost: 1.5,
                        task_slots: 8,
                        running_tasks: 3,
                        reserved: 1,
                        plugins: (0..10).map(|i| format!("ab/p{i}@1.0.0")).collect(),
                        plugins_omitted: 0,
                    }),
                },
                DiagPeer {
                    peer_id: "cc33".into(),
                    display_name: String::new(),
                    trust: "observer".into(),
                    paths: vec![],
                    route: None,
                    worker: None,
                },
            ],
            untrusted_sightings: 1,
            probed: true,
            peer_store_error: None,
            mdns_name_contested: false,
            local_worker: None,
        }
    }

    #[test]
    fn a_contested_mdns_name_is_reported() {
        let mut report = sample();
        assert!(!render_text(&report).contains("mDNS name"));
        report.mdns_name_contested = true;
        assert!(render_text(&report).contains("answers for this node's mDNS name"));
    }

    #[test]
    fn the_words_of_a_peer_cannot_control_the_terminal() {
        let mut report = sample();
        let why = "closed by peer: bye\n  desk2  [trusted]\u{1b}[2J";
        for rtt_ms in [None, Some(4.25)] {
            report.peers[0].paths[0].rtt_ms = rtt_ms;
            report.peers[0].paths[0].probe_error = Some(why.into());
            let text = render_text(&report);
            let shown = r"closed by peer: bye\n  desk2  [trusted]\u{1b}[2J";
            assert!(text.contains(shown), "{text}");
            assert!(!text.contains('\u{1b}'), "{text}");
        }
    }

    #[test]
    fn text_report_covers_every_section() {
        let t = render_text(&sample());
        for needle in [
            "Mesh diagnostics for laptop (aa11)",
            "configured: local, iroh, tailscale",
            "running:    local, iroh",
            "! tailscale is configured but not running",
            "10.0.0.2:41641",
            "state: stopped (since: 2026-11-04T15:56:34Z, reason: NeedsLogin), for 12s",
            "the tailnet is not active",
            "Trusted peers (2)",
            "desk  bb22  [trusted]",
            "reachability: iroh",
            "rtt 4.2 ms",
            "(unnamed)  cc33  [observer]",
            "no path: no transport currently knows",
            "add its address under [scheduler] peers, or pair with it again if both devices use \
             relays",
            "Probe: 1 of 2 trusted peer(s) answered",
            "1 untrusted mDNS sighting(s)",
            "route: iroh  (last used: iroh, 3s ago)",
            "skipped tailscale: tailnet stopped (NeedsLogin)",
            "worker: 8 core(s), 16.0 GiB, GPU cuda, 8.0 GiB; 8 task slot(s), 3 running, 1 of \
             them from this node; cost 1.5; reported 12s ago",
            "ab/p7@1.0.0, and 2 more",
        ] {
            assert!(t.contains(needle), "missing {needle:?} in:\n{t}");
        }
    }

    /// A daemon that does not say when a state began.
    #[test]
    fn a_state_without_a_start_time_shows_its_reason() {
        let mut r = sample();
        r.tailscale.as_mut().unwrap().since_unix_secs = None;
        let t = render_text(&r);
        assert!(t.contains("state: stopped (NeedsLogin), for 12s"), "{t}");
    }

    /// The result of a daemon that knows nothing about workers, and a peer
    /// about which only the defaults are known.
    #[test]
    fn a_guess_is_not_shown_as_a_fact() {
        let mut old = serde_json::to_value(sample()).unwrap();
        old["peers"][0].as_object_mut().unwrap().remove("worker");
        let mut r: DiagMeshResult = serde_json::from_value(old).unwrap();
        assert!(!render_text(&r).contains("worker:"));
        r.peers[0].worker = Some(DiagWorker {
            source: "default".into(),
            report: "unsupported".into(),
            cpu_cores: 1.0,
            task_slots: 1,
            ..DiagWorker::default()
        });
        let t = render_text(&r);
        assert!(
            t.contains("hardware not known, assumed (report: unsupported)"),
            "{t}"
        );
    }
}
