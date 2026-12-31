//! Finding the device that shows the code over a tailnet.
//!
//! mDNS does not cross a tailnet. There, the device that shows the code
//! answers a small question on [`PAIRING_TAILNET_PORT`] ([`TailnetBeacon`]),
//! and the device that enters the code asks every online node of the tailnet
//! ([`discover_tailnet_hosts`]). The answer is what the mDNS beacon tells the
//! LAN: name, version and the port of the QUIC listener. The key comes from
//! the handshake of the connection, so it is proven and not only announced.
//! The pairing itself runs over QUIC, to the tailnet address of the device.
//!
//! **The code has no part in this.** It is not in the question, not in the
//! answer, and it does not choose a device: the user does, from the list that
//! both searches gave ([`merge_candidates`]). Anything derived from a 6-digit
//! code and sent to a whole tailnet could be reversed by every node of it.
//!
//! Every node that the ACL of the tailnet lets connect can ask, because a
//! device that is not paired yet is on no allowlist. The answer is limited to
//! what a stranger on the LAN learns too.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_tailscale::{
    AclMode, AddressPolicy, MeshTailscale, MeshTailscaleConfig, MeshTailscaleError, RequestHandler,
    RequestProtocol, TailscalePeer, TailscaleStatus,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tracing::debug;

use crate::mesh::PairingCandidate;
use crate::net::sanitize_display_name;

/// TCP port on the tailnet on which a device that shows a code can be found.
/// Fixed, because both devices must know it beforehand; the daemon's own port
/// (41643) may be in use by a daemon that runs at the same time.
pub const PAIRING_TAILNET_PORT: u16 = 41644;

/// The sub-protocol of the question.
pub const PAIRING_BEACON_PROTOCOL: &[u8] = b"entangle/pair-beacon/1";

/// The question. Always the same bytes.
const QUESTION: &[u8] = br#"{"v":1}"#;
/// Longest question that is answered.
const MAX_QUESTION: usize = 64;
/// Longest message in either direction.
const MAX_MESSAGE: usize = 1024;
/// Most nodes that are asked, and how long each may take.
const MAX_ASKED: usize = 16;
const ANSWER_TIMEOUT: Duration = Duration::from_secs(3);

/// The answer.
#[derive(Debug, Serialize, Deserialize)]
struct Announcement {
    v: u8,
    name: String,
    quic_port: u16,
    #[serde(default)]
    version: String,
}

fn config(bind: SocketAddr, policy: AddressPolicy) -> MeshTailscaleConfig {
    MeshTailscaleConfig {
        acl_mode: AclMode::TrustTailnet,
        bind_ip: bind.ip(),
        port: bind.port(),
        address_policy: policy,
        max_frame_bytes: MAX_MESSAGE,
        connect_timeout: ANSWER_TIMEOUT,
        handshake_timeout: ANSWER_TIMEOUT,
        request_timeout: ANSWER_TIMEOUT,
        idle_timeout: Duration::from_secs(10),
        max_connections: 16,
        max_connections_per_peer: 2,
        ..MeshTailscaleConfig::default()
    }
}

struct Answer(Vec<u8>);

#[async_trait::async_trait]
impl RequestHandler for Answer {
    async fn handle(&self, _peer: PeerId, question: Vec<u8>) -> Vec<u8> {
        if question.len() > MAX_QUESTION {
            return Vec::new();
        }
        self.0.clone()
    }
}

/// Makes a device that shows a code findable over the tailnet. Dropping it
/// stops it.
#[derive(Debug)]
pub struct TailnetBeacon {
    transport: MeshTailscale,
    _server: JoinSet<()>,
}

impl TailnetBeacon {
    /// Answer on `bind` that the device `name` listens for a pairing on the
    /// QUIC port `quic_port`. `policy` is [`AddressPolicy::TailnetOnly`]
    /// outside of tests: sources that are not tailnet addresses are closed
    /// unread.
    pub async fn start(
        identity: &IdentityKeyPair,
        name: &str,
        quic_port: u16,
        bind: SocketAddr,
        policy: AddressPolicy,
    ) -> Result<Self, MeshTailscaleError> {
        let answer = serde_json::to_vec(&Announcement {
            v: 1,
            name: sanitize_display_name(name),
            quic_port,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        })
        .map_err(|e| MeshTailscaleError::Protocol(e.to_string()))?;
        let transport = MeshTailscale::start(identity, config(bind, policy)).await?;
        let mut server = JoinSet::new();
        let serving = transport.clone();
        server.spawn(async move {
            serving
                .serve_protocols(vec![(
                    PAIRING_BEACON_PROTOCOL.to_vec(),
                    Arc::new(RequestProtocol(Arc::new(Answer(answer)))),
                )])
                .await;
        });
        Ok(Self {
            transport,
            _server: server,
        })
    }

    /// Where it listens.
    pub fn local_addr(&self) -> SocketAddr {
        self.transport.local_addr()
    }

    /// Stop answering.
    pub async fn stop(&self) {
        self.transport.shutdown().await;
    }
}

/// Ask the online nodes of `status` whether they show a pairing code, on
/// `port` ([`PAIRING_TAILNET_PORT`] outside of tests).
///
/// Takes about `window`, less if every node answers sooner, plus at most 3 s
/// for the answers. This device's key is not shown to anybody.
pub async fn discover_tailnet_hosts(
    local_peer_id: PeerId,
    status: &TailscaleStatus,
    port: u16,
    policy: AddressPolicy,
    window: Duration,
) -> Result<Vec<PairingCandidate>, MeshTailscaleError> {
    let nowhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let transport =
        MeshTailscale::start(&IdentityKeyPair::generate(), config(nowhere, policy)).await?;
    let nodes = transport
        .discover_on_port_within(status, port, window)
        .await;
    let mut asked = JoinSet::new();
    for node in nodes
        .into_iter()
        .filter(|n| n.peer_id != local_peer_id)
        .take(MAX_ASKED)
    {
        let transport = transport.clone();
        asked.spawn(async move {
            let answer = tokio::time::timeout(ANSWER_TIMEOUT, ask(&transport, &node)).await;
            match answer {
                Ok(Ok(candidate)) => Some(candidate),
                Ok(Err(e)) => {
                    debug!(node = %node.addr, error = %e, "tailnet pairing search: no usable answer");
                    None
                }
                Err(_) => None,
            }
        });
    }
    let mut found = Vec::new();
    while let Some(answer) = asked.join_next().await {
        found.extend(answer.ok().flatten());
    }
    transport.shutdown().await;
    Ok(found)
}

async fn ask(
    transport: &MeshTailscale,
    node: &TailscalePeer,
) -> Result<PairingCandidate, MeshTailscaleError> {
    let mut conn = transport
        .connect_protocol(node, PAIRING_BEACON_PROTOCOL)
        .await?;
    let answer = conn.request(QUESTION).await?;
    candidate(node, &answer).ok_or_else(|| {
        MeshTailscaleError::Protocol("the answer is not a pairing announcement".into())
    })
}

/// What `node` announced, if this version understands it.
fn candidate(node: &TailscalePeer, answer: &[u8]) -> Option<PairingCandidate> {
    let a: Announcement = serde_json::from_slice(answer).ok()?;
    if a.v != 1 || a.quic_port == 0 {
        return None;
    }
    Some(PairingCandidate {
        peer_id: node.peer_id,
        display_name: sanitize_display_name(&a.name),
        public_key: node.public_key,
        addrs: vec![SocketAddr::new(node.addr.ip(), a.quic_port)],
        version: sanitize_display_name(&a.version),
        tailnet_only: true,
    })
}

/// One list of what the LAN and the tailnet gave. A device that was found on
/// both is listed once, with its LAN addresses first.
pub fn merge_candidates(
    lan: Vec<PairingCandidate>,
    tailnet: Vec<PairingCandidate>,
) -> Vec<PairingCandidate> {
    let mut all = lan;
    for candidate in tailnet {
        match all.iter_mut().find(|c| c.peer_id == candidate.peer_id) {
            Some(known) => {
                for addr in candidate.addrs {
                    if !known.addrs.contains(&addr) {
                        known.addrs.push(addr);
                    }
                }
            }
            None => all.push(candidate),
        }
    }
    crate::mesh::sort_candidates(&mut all);
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_mesh_tailscale::TailnetNode;
    use std::sync::Mutex;

    const WINDOW: Duration = Duration::from_secs(5);

    /// What a node of the tailnet that is not paired can hold here.
    #[test]
    fn the_beacon_is_bounded() {
        let policy = AddressPolicy::TailnetOnly;
        let config = config(loopback(0), policy);
        assert_eq!(config.address_policy, policy);
        assert!(config.max_connections <= 16);
        assert!(config.max_connections_per_peer <= 2);
        assert!(config.max_frame_bytes <= 1024);
        for limit in [
            config.connect_timeout,
            config.handshake_timeout,
            config.request_timeout,
        ] {
            assert!(limit <= Duration::from_secs(3), "{limit:?}");
        }
        assert!(config.idle_timeout <= Duration::from_secs(10));
    }

    fn loopback(port: u16) -> SocketAddr {
        (Ipv4Addr::LOCALHOST, port).into()
    }

    /// A tailnet whose nodes have these addresses.
    fn tailnet(ips: &[&str]) -> TailscaleStatus {
        let mut status = TailscaleStatus::parse(r#"{"BackendState":"Running"}"#).unwrap();
        status.peers = ips
            .iter()
            .map(|ip| TailnetNode {
                online: true,
                dns_name: format!("node-{ip}"),
                ips: vec![ip.parse().unwrap()],
                host_name: String::new(),
            })
            .collect();
        status
    }

    async fn search(
        status: &TailscaleStatus,
        port: u16,
        window: Duration,
    ) -> Vec<PairingCandidate> {
        let me = PeerId::from_public_key_bytes(&[9; 32]);
        discover_tailnet_hosts(me, status, port, AddressPolicy::Any, window)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_beacon_is_found_with_its_key_and_quic_port() {
        let id = IdentityKeyPair::generate();
        let beacon =
            TailnetBeacon::start(&id, "stu\u{1b}dio", 5000, loopback(0), AddressPolicy::Any)
                .await
                .unwrap();
        let port = beacon.local_addr().port();
        let status = tailnet(&["127.0.0.1"]);
        let found = search(&status, port, WINDOW).await;
        assert_eq!(found.len(), 1, "{found:?}");
        let c = &found[0];
        assert_eq!(c.public_key, *id.public().as_bytes());
        assert_eq!(c.peer_id, PeerId::from_public_key_bytes(&c.public_key));
        assert_eq!(c.addrs, [loopback(5000)]);
        assert_eq!(c.display_name, "studio");
        assert!(c.tailnet_only);

        // This device does not find itself.
        let none = discover_tailnet_hosts(c.peer_id, &status, port, AddressPolicy::Any, WINDOW);
        assert!(none.await.unwrap().is_empty());
        beacon.stop().await;
        assert!(search(&status, port, WINDOW).await.is_empty());
    }

    /// The daemon's rule for what is a tailnet address holds here too.
    #[tokio::test]
    async fn sources_outside_the_tailnet_get_no_answer() {
        let id = IdentityKeyPair::generate();
        let policy = AddressPolicy::TailnetOnly;
        let beacon = TailnetBeacon::start(&id, "studio", 5000, loopback(0), policy)
            .await
            .unwrap();
        let port = beacon.local_addr().port();
        let status = tailnet(&["127.0.0.1"]);
        assert!(search(&status, port, WINDOW).await.is_empty());
    }

    /// A node that accepts the connection and says nothing: the search ends
    /// with its window and gives what the others said.
    #[tokio::test]
    async fn a_silent_node_does_not_delay_the_search_past_its_window() {
        let id = IdentityKeyPair::generate();
        let beacon = TailnetBeacon::start(&id, "studio", 5000, loopback(0), AddressPolicy::Any)
            .await
            .unwrap();
        let port = beacon.local_addr().port();
        let silent = tokio::net::TcpListener::bind(("127.0.0.2", port)).await;
        let _held = silent.expect("another loopback address");
        let status = tailnet(&["127.0.0.1", "127.0.0.2"]);
        let search = search(&status, port, Duration::from_secs(1));
        let found = tokio::time::timeout(Duration::from_secs(10), search)
            .await
            .expect("bounded");
        assert_eq!(found.len(), 1, "{found:?}");
    }

    #[test]
    fn an_invalid_announcement_is_dropped() {
        let node = TailscalePeer::new([1; 32], loopback(PAIRING_TAILNET_PORT));
        let good = br#"{"v":1,"name":"studio","quic_port":5000,"version":"1"}"#;
        assert!(candidate(&node, good).is_some());
        for bad in [
            &br#"{"v":2,"name":"studio","quic_port":5000}"#[..],
            br#"{"v":1,"name":"studio","quic_port":0}"#,
            br#"{"v":1,"name":"studio"}"#,
            b"",
            b"studio",
        ] {
            assert!(candidate(&node, bad).is_none());
        }
        let long = format!(r#"{{"v":1,"name":"{}","quic_port":1}}"#, "x".repeat(500));
        let c = candidate(&node, long.as_bytes()).unwrap();
        assert!(c.display_name.len() <= 64);
    }

    #[tokio::test]
    async fn a_large_question_is_not_answered() {
        let answer = Answer(b"answer".to_vec());
        let peer = PeerId::from_public_key_bytes(&[1; 32]);
        assert_eq!(answer.handle(peer, QUESTION.to_vec()).await, b"answer");
        let large = vec![b'x'; MAX_QUESTION + 1];
        assert!(answer.handle(peer, large).await.is_empty());

        // Above the cap of the transport nothing is read at all.
        let id = IdentityKeyPair::generate();
        let beacon = TailnetBeacon::start(&id, "studio", 5000, loopback(0), AddressPolicy::Any)
            .await
            .unwrap();
        let caller = MeshTailscaleConfig {
            max_frame_bytes: 1 << 20,
            ..config(loopback(0), AddressPolicy::Any)
        };
        let caller = MeshTailscale::start(&IdentityKeyPair::generate(), caller)
            .await
            .unwrap();
        let node = TailscalePeer::new(*id.public().as_bytes(), beacon.local_addr());
        let mut conn = caller
            .connect_protocol(&node, PAIRING_BEACON_PROTOCOL)
            .await
            .unwrap();
        assert!(conn.request(&vec![0; MAX_MESSAGE + 1]).await.is_err());
    }

    struct Recorder(Mutex<Vec<Vec<u8>>>);

    #[async_trait::async_trait]
    impl RequestHandler for Recorder {
        async fn handle(&self, _peer: PeerId, question: Vec<u8>) -> Vec<u8> {
            self.0.lock().unwrap().push(question);
            br#"{"v":1,"name":"studio","quic_port":5000}"#.to_vec()
        }
    }

    /// Every node of the tailnet sees the question, so it must say nothing
    /// about the code. It is the same for every search.
    #[tokio::test]
    async fn the_question_is_constant() {
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
        let node = MeshTailscale::start(
            &IdentityKeyPair::generate(),
            config(loopback(0), AddressPolicy::Any),
        )
        .await
        .unwrap();
        let handler = Arc::new(RequestProtocol(Arc::clone(&recorder)));
        let serving = node.clone();
        tokio::spawn(async move {
            serving
                .serve_protocols(vec![(PAIRING_BEACON_PROTOCOL.to_vec(), handler)])
                .await;
        });
        let status = tailnet(&["127.0.0.1"]);
        for _ in 0..2 {
            let port = node.local_addr().port();
            assert_eq!(search(&status, port, WINDOW).await.len(), 1);
        }
        assert_eq!(*recorder.0.lock().unwrap(), [QUESTION, QUESTION]);
    }

    #[test]
    fn lan_and_tailnet_sightings_of_one_device_are_merged() {
        let seen = |key: u8, name: &str, addr: &str, tailnet_only: bool| PairingCandidate {
            peer_id: PeerId::from_public_key_bytes(&[key; 32]),
            display_name: name.into(),
            public_key: [key; 32],
            addrs: vec![addr.parse().unwrap()],
            version: String::new(),
            tailnet_only,
        };
        let merged = merge_candidates(
            vec![seen(1, "studio", "192.168.1.2:5000", false)],
            vec![
                seen(2, "attic", "100.64.0.2:6000", true),
                seen(1, "studio", "100.64.0.1:5000", true),
            ],
        );
        assert_eq!(merged.len(), 2);
        assert!(merged[0].display_name == "attic" && merged[0].tailnet_only);
        let studio = &merged[1];
        assert!(!studio.tailnet_only);
        let addrs: Vec<String> = studio.addrs.iter().map(ToString::to_string).collect();
        assert_eq!(addrs, ["192.168.1.2:5000", "100.64.0.1:5000"]);
    }
}
