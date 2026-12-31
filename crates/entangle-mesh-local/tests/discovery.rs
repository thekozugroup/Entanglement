//! Integration tests for `entangle-mesh-local` discovery.
//!
//! Real mDNS tests require multicast on a live loopback/LAN interface, which
//! is unreliable in sandboxed CI environments. The non-ignored smoke test
//! tolerates a daemon bind failure gracefully. The `manual_` tests are marked
//! `#[ignore]` and must be run explicitly:
//!
//! ```text
//! cargo test -p entangle-mesh-local -- --ignored manual_
//! ```

use entangle_mesh_local::{Discovery, DiscoveryConfig, DiscoveryError, HardwareAdvert, LocalPeer};
use entangle_types::peer_id::PeerId;

/// Fixed 32-byte seed for a deterministic peer id in tests.
const KEY_A: [u8; 32] = [0xAA; 32];
const KEY_B: [u8; 32] = [0xBB; 32];

fn make_config(key: &[u8; 32], port: u16, name: &str) -> DiscoveryConfig {
    DiscoveryConfig {
        local: LocalPeer {
            peer_id: PeerId::from_public_key_bytes(key),
            display_name: name.to_string(),
            port,
            version: env!("CARGO_PKG_VERSION").to_string(),
            hardware: None,
        },
        announce_interval_secs: 30,
        channel_capacity: 64,
    }
}

fn make_config_with_hardware(key: &[u8; 32], port: u16, name: &str) -> DiscoveryConfig {
    DiscoveryConfig {
        local: LocalPeer {
            peer_id: PeerId::from_public_key_bytes(key),
            display_name: name.to_string(),
            port,
            version: env!("CARGO_PKG_VERSION").to_string(),
            hardware: Some(HardwareAdvert {
                cpu_cores: 8.0,
                memory_bytes: 16_000_000_000,
                gpu_backend: None,
                gpu_vram_bytes: 0,
                network_bandwidth_bps: 1_000_000_000,
                npu_vendor: None,
            }),
        },
        announce_interval_secs: 30,
        channel_capacity: 64,
    }
}

// ── non-ignored unit test ─────────────────────────────────────────────────────

/// Smoke test: create a Discovery, announce, then shut it down.
///
/// If the mDNS daemon cannot bind (sandboxed CI), we accept the error and pass.
#[test]
fn smoke_announce_and_shutdown() {
    let config = make_config(&KEY_A, 17700, "test-node-a");
    let discovery = match Discovery::new(config) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Discovery::new failed (expected in sandbox): {e}");
            return;
        }
    };

    if let Err(e) = discovery.start_announcing() {
        eprintln!("start_announcing failed (expected in sandbox): {e}");
        // Still attempt shutdown; ignore its result too.
        let _ = discovery.shutdown();
        return;
    }

    match discovery.shutdown() {
        Ok(()) => {}
        Err(e) => eprintln!("shutdown failed (non-fatal in sandbox): {e}"),
    }
}

// ── HardwareAdvert unit tests ─────────────────────────────────────────────────

/// Verify that a `LocalPeer` carrying a `HardwareAdvert` is correctly
/// accepted by `DiscoveryConfig` and that the hardware fields are readable.
///
/// This does NOT run mDNS — it purely constructs the config and inspects the
/// in-memory struct (the TXT encoding path is exercised indirectly by
/// `smoke_announce_and_shutdown` which calls `start_announcing` → `txt_map`).
#[test]
fn local_peer_with_hardware_advert_fields() {
    let cfg = make_config_with_hardware(&KEY_A, 17710, "hw-node");
    let hw = cfg
        .local
        .hardware
        .as_ref()
        .expect("hardware should be Some");

    assert_eq!(hw.cpu_cores, 8.0);
    assert_eq!(hw.memory_bytes, 16_000_000_000);
    assert!(hw.gpu_backend.is_none());
    assert_eq!(hw.gpu_vram_bytes, 0);
    assert_eq!(hw.network_bandwidth_bps, 1_000_000_000);
}

/// `HardwareAdvert` with a GPU backend is preserved.
#[test]
fn local_peer_hardware_with_gpu() {
    use entangle_types::resource::GpuBackend;

    let cfg = DiscoveryConfig {
        local: LocalPeer {
            peer_id: PeerId::from_public_key_bytes(&KEY_B),
            display_name: "gpu-node".into(),
            port: 17711,
            version: env!("CARGO_PKG_VERSION").into(),
            hardware: Some(HardwareAdvert {
                cpu_cores: 16.0,
                memory_bytes: 32_000_000_000,
                gpu_backend: Some(GpuBackend::Metal),
                gpu_vram_bytes: 8_000_000_000,
                network_bandwidth_bps: 10_000_000_000,
                npu_vendor: Some("apple".into()),
            }),
        },
        announce_interval_secs: 30,
        channel_capacity: 64,
    };

    let hw = cfg.local.hardware.as_ref().unwrap();
    assert_eq!(hw.gpu_backend, Some(GpuBackend::Metal));
    assert_eq!(hw.gpu_vram_bytes, 8_000_000_000);
    assert_eq!(hw.cpu_cores, 16.0);
}

/// `DiscoveryConfig::default()` produces a `LocalPeer` with `hardware: None`.
#[test]
fn default_config_has_no_hardware() {
    let cfg = DiscoveryConfig::default();
    assert!(cfg.local.hardware.is_none());
}

// ── lifecycle guard ───────────────────────────────────────────────────────────

/// A second `start_announcing` on the same `Discovery` must be rejected with
/// [`DiscoveryError::AlreadyRunning`] rather than double-registering the service
/// and racing the shared peer map.
///
/// Tolerant of sandboxes where the mDNS daemon cannot bind: if the first
/// announce cannot even start, there is nothing to guard and the test passes
/// trivially (mirroring `smoke_announce_and_shutdown`).
#[test]
fn double_start_announcing_is_already_running() {
    let discovery = match Discovery::new(make_config(&KEY_A, 17720, "double-node")) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Discovery::new failed (expected in sandbox): {e}");
            return;
        }
    };

    if let Err(e) = discovery.start_announcing() {
        eprintln!("first start_announcing failed (expected in sandbox): {e}");
        return;
    }

    let err = discovery
        .start_announcing()
        .expect_err("second start_announcing must be rejected");
    assert!(
        matches!(err, DiscoveryError::AlreadyRunning),
        "expected AlreadyRunning, got {err:?}"
    );

    let _ = discovery.shutdown();
}

// ── ignored manual integration tests ─────────────────────────────────────────

/// Starts two `Discovery` instances on different peer_ids, browses for 5 s,
/// and asserts each sees the other.
///
/// Run with: `cargo test -p entangle-mesh-local -- --ignored manual_two_instances_see_each_other`
#[tokio::test]
#[ignore]
async fn manual_two_instances_see_each_other() {
    use tokio::time::{timeout, Duration};

    // Identities no other test announces: mDNS renames the second announcer of
    // an instance name, and a renamed record is rejected.
    let config_a = make_config(&[0xA1; 32], 17701, "node-a");
    let config_b = make_config(&[0xB1; 32], 17702, "node-b");

    let id_a = config_a.local.peer_id;
    let id_b = config_b.local.peer_id;

    let disc_a = Discovery::new(config_a).expect("Discovery A");
    let disc_b = Discovery::new(config_b).expect("Discovery B");

    disc_a.start_announcing().expect("announce A");
    disc_b.start_announcing().expect("announce B");

    let mut rx_a = disc_a.subscribe();
    let mut rx_b = disc_b.subscribe();

    disc_a.spawn_browser().expect("browser A");
    disc_b.spawn_browser().expect("browser B");

    // Wait up to 5 s for each side to see the other.
    let saw_b_from_a = timeout(Duration::from_secs(5), async {
        loop {
            match rx_a.recv().await {
                Ok(entangle_mesh_local::DiscoveryEvent::PeerAppeared(p)) if p.peer_id == id_b => {
                    break true
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(false);

    let saw_a_from_b = timeout(Duration::from_secs(5), async {
        loop {
            match rx_b.recv().await {
                Ok(entangle_mesh_local::DiscoveryEvent::PeerAppeared(p)) if p.peer_id == id_a => {
                    break true
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(false);

    disc_a.shutdown().ok();
    disc_b.shutdown().ok();

    assert!(saw_b_from_a, "node-a did not see node-b within 5 s");
    assert!(saw_a_from_b, "node-b did not see node-a within 5 s");
}

/// A transport bound to one address is seen there alone, and one bound to the
/// wildcard is seen at interface addresses, both on the bound port.
///
/// Run with: `cargo test -p entangle-mesh-local -- --ignored manual_bound_transports`
#[tokio::test]
#[ignore]
async fn manual_bound_transports_are_seen_at_their_addresses() {
    use entangle_mesh_local::{DiscoveryEvent, PeerSeen};
    use std::net::SocketAddr;
    use tokio::time::{timeout, Duration};

    async fn sighting(key: [u8; 32], sockets: &[&str], addresses: usize) -> PeerSeen {
        let id = PeerId::from_public_key_bytes(&key);
        let observer = Discovery::new(make_config(&[0x0B; 32], 1, "observer")).expect("observer");
        let mut events = observer.subscribe();
        observer.spawn_browser().expect("browser");
        let announcer = Discovery::new(make_config(&key, 7001, "announcer"))
            .expect("announcer")
            .with_bound_transport(
                key,
                sockets.iter().map(|s| s.parse().expect("socket")).collect(),
            );
        announcer.start_announcing().expect("announce");
        let seen = timeout(Duration::from_secs(10), async {
            loop {
                match events.recv().await.expect("events") {
                    // The addresses of one record can come one after another.
                    DiscoveryEvent::PeerAppeared(p) | DiscoveryEvent::PeerUpdated(p)
                        if p.peer_id == id && p.addresses.len() >= addresses =>
                    {
                        break p
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("the announcer was not seen");
        announcer.shutdown().ok();
        observer.shutdown().ok();
        seen
    }

    let concrete = sighting([0xC1; 32], &["127.0.0.1:41641"], 1).await;
    assert_eq!(
        concrete.dial_targets(),
        vec!["127.0.0.1:41641".parse::<SocketAddr>().unwrap()]
    );

    let wildcard = sighting([0xC2; 32], &["0.0.0.0:41642"], 1).await;
    assert_eq!(wildcard.port, 41642);
    let targets = wildcard.dial_targets();
    assert!(!targets.is_empty());
    assert!(targets
        .iter()
        .all(|t| t.is_ipv4() && !t.ip().is_unspecified() && t.port() == 41642));

    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("no IPv6 on this host; sockets of both families are not tested");
        return;
    }
    let both = sighting([0xC4; 32], &["127.0.0.1:41643", "[::1]:41643"], 2).await;
    let mut targets = both.dial_targets();
    targets.sort_unstable();
    let bound = ["127.0.0.1:41643", "[::1]:41643"].map(|s| s.parse::<SocketAddr>().unwrap());
    assert_eq!(targets, bound);
}

/// A node that shuts down is removed at once by its goodbye, not when its
/// records expire.
///
/// Run with: `cargo test -p entangle-mesh-local -- --ignored manual_a_goodbye`
#[tokio::test]
#[ignore]
async fn manual_a_goodbye_removes_the_peer() {
    use entangle_mesh_local::DiscoveryEvent;
    use tokio::sync::broadcast::Receiver;
    use tokio::time::{timeout, Duration};

    async fn wait(events: &mut Receiver<DiscoveryEvent>, id: PeerId, appeared: bool) {
        timeout(Duration::from_secs(10), async {
            loop {
                match events.recv().await.expect("events") {
                    DiscoveryEvent::PeerAppeared(p) if appeared && p.peer_id == id => break,
                    DiscoveryEvent::PeerDisappeared { peer_id, .. }
                        if !appeared && peer_id == id =>
                    {
                        break
                    }
                    _ => {}
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no event (appeared = {appeared})"));
    }

    let observer = Discovery::new(make_config(&[0x0C; 32], 1, "observer")).expect("observer");
    let mut events = observer.subscribe();
    observer.spawn_browser().expect("browser");
    let announcer = Discovery::new(make_config(&[0xC3; 32], 7001, "leaver")).expect("announcer");
    let id = PeerId::from_public_key_bytes(&[0xC3; 32]);
    announcer.start_announcing().expect("announce");
    wait(&mut events, id, true).await;
    announcer.shutdown().expect("goodbye sent");
    wait(&mut events, id, false).await;
    observer.shutdown().ok();
}

/// Whoever supervises the browser learns that it has ended, and not before.
#[tokio::test]
async fn the_end_of_the_browser_is_seen() {
    use tokio::time::{timeout, Duration};

    let Ok(d) = Discovery::new(make_config(&KEY_A, 7001, "ends")) else {
        return; // mDNS daemon cannot bind in this sandbox
    };
    let wait = Duration::from_millis(50);
    assert!(
        timeout(wait, d.browser_ended()).await.is_err(),
        "no browser"
    );
    d.spawn_browser().expect("browser");
    let ended = d.browser_ended();
    assert!(timeout(wait, d.browser_ended()).await.is_err(), "it runs");
    d.stop_browser().expect("stop");
    timeout(Duration::from_secs(10), ended)
        .await
        .expect("ended");
    let _ = d.shutdown();
}

/// `peer_count` agrees with `snapshot_peers().len()` without cloning the table.
#[tokio::test]
async fn peer_count_matches_snapshot_len() {
    let Ok(d) = Discovery::new(make_config(&KEY_A, 7001, "count")) else {
        return; // mDNS daemon cannot bind in this sandbox
    };
    assert_eq!(d.peer_count().await, d.snapshot_peers().await.len());
    assert_eq!(d.peer_count().await, 0);
    let _ = d.shutdown();
}

/// A DNS record of class IN, with the cache-flush bit if `flush`.
fn dns_record(name: &str, rtype: u16, flush: bool, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut out = dns_name(name);
    out.extend(rtype.to_be_bytes());
    out.extend((if flush { 0x8001u16 } else { 1 }).to_be_bytes());
    out.extend(ttl.to_be_bytes());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

fn dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out
}

/// Send an mDNS response with these records on the loopback interface.
fn send_mdns(records: &[Vec<u8>]) {
    use std::net::{Ipv4Addr, UdpSocket};
    let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, records.len() as u8, 0, 0, 0, 0];
    packet.extend(records.concat());
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("socket");
    socket
        .send_to(&packet, "224.0.0.251:5353")
        .expect("send to the mDNS group");
}

/// SRV data: priority, weight, port, target.
fn srv(port: u16, host: &str) -> Vec<u8> {
    let mut data = vec![0, 0, 0, 0];
    data.extend(port.to_be_bytes());
    data.extend(dns_name(host));
    data
}

/// Another host that answers for this node's name while it starts makes the
/// node invisible only until the next attempt.
///
/// Run with: `cargo test -p entangle-mesh-local -- --ignored manual_a_lost_name`
#[tokio::test]
#[ignore]
async fn manual_a_lost_name_is_taken_back() {
    use entangle_mesh_local::DiscoveryEvent;
    use std::time::{Duration, Instant};

    let service = "_ent-t-lost._udp.local.";
    let key = [0xD1; 32];
    let id = PeerId::from_public_key_bytes(&key);
    let new = |key: &[u8; 32]| {
        Discovery::new(make_config(key, 7001, "node"))
            .and_then(|d| d.with_service_type(service))
            .expect("discovery")
    };
    let observer = new(&[0x0D; 32]);
    let mut events = observer.subscribe();
    observer.spawn_browser().expect("browser");
    let node = new(&key).with_bound_transport(key, vec!["127.0.0.1:41641".parse().unwrap()]);
    node.start_announcing().expect("announce");

    let name = format!("{}.{service}", id.to_hex());
    let deadline = Instant::now() + Duration::from_secs(10);
    while !node.name_contested() {
        assert!(Instant::now() < deadline, "the library kept the name");
        send_mdns(&[dns_record(&name, 33, true, 120, &srv(9, "other.local."))]);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let DiscoveryEvent::PeerAppeared(p) = events.recv().await.expect("events") {
                if p.peer_id == id {
                    break;
                }
            }
        }
    })
    .await
    .expect("the node stayed invisible");
    // The name counts as taken back when it was announced for a few seconds.
    let deadline = Instant::now() + Duration::from_secs(30);
    while node.name_contested() {
        assert!(Instant::now() < deadline, "the name stayed contested");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    node.shutdown().expect("goodbye sent");
    observer.shutdown().ok();
}

/// One forged record in the name of a known peer hides it only until the
/// daemon asks the LAN again, whatever lifetime the record claims.
///
/// Run with: `cargo test -p entangle-mesh-local -- --ignored manual_a_forged_record`
#[tokio::test]
#[ignore]
async fn manual_a_forged_record_does_not_last() {
    use std::time::{Duration, Instant};

    let service = "_ent-t-forge._udp.local.";
    let key = [0xD2; 32];
    let id = PeerId::from_public_key_bytes(&key);
    let new = |key: &[u8; 32]| {
        Discovery::new(make_config(key, 7001, "node"))
            .and_then(|d| d.with_service_type(service))
            .expect("discovery")
    };
    let observer = new(&[0x0E; 32]).with_known_peers(move |peer| *peer == id);
    observer.spawn_browser().expect("browser");
    let node = new(&key).with_bound_transport(key, vec!["127.0.0.1:41641".parse().unwrap()]);
    node.start_announcing().expect("announce");

    let port_becomes = async |port: u16, within: Duration| {
        let deadline = Instant::now() + within;
        loop {
            let seen = observer.snapshot_peers().await;
            if seen.iter().any(|p| p.mesh_port == Some(port)) {
                return;
            }
            assert!(Instant::now() < deadline, "not seen at port {port}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    port_becomes(41641, Duration::from_secs(10)).await;
    // The library replaces records only when they are older than one second.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let name = format!("{}.{service}", id.to_hex());
    let mut txt = Vec::new();
    for value in [
        format!("peer_id={}", id.to_hex()),
        format!("public_key={}", hex::encode(key)),
        "mesh_port=9".to_owned(),
    ] {
        txt.push(value.len() as u8);
        txt.extend(value.as_bytes());
    }
    let ttl = u32::MAX;
    send_mdns(&[
        dns_record(service, 12, false, ttl, &dns_name(&name)),
        dns_record(&name, 33, true, ttl, &srv(9, "other.local.")),
        dns_record(&name, 16, true, ttl, &txt),
        dns_record("other.local.", 1, true, ttl, &[127, 0, 0, 1]),
    ]);
    port_becomes(9, Duration::from_secs(10)).await;
    port_becomes(41641, Duration::from_secs(60)).await;
    node.shutdown().ok();
    observer.shutdown().ok();
}
