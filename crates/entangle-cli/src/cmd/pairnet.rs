//! What `config.toml` says about the network, as far as pairing needs it.
//!
//! Pairing opens its own endpoints and works without a daemon, but it obeys
//! the settings of this node: a relay is contacted only if the daemon would
//! contact it, and the tailnet is searched only if `mesh.tailscale` is on.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use entangle_bin::config::Config;
use entangle_mesh_iroh::MeshIroh;
use entangle_mesh_tailscale::{
    check_versions, is_tailnet_ip, AddressPolicy, CliStatusSource, TailnetState, TailscaleStatus,
};
use entangle_pairing::mesh::{
    addresses_with_relay, parse_node_addr, IrohPeer, PairingCandidate, PairingRelays, RelayKey,
};
use entangle_pairing::tailnet::{discover_tailnet_hosts, TailnetBeacon, PAIRING_TAILNET_PORT};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

/// How long the daemon may take to say where it can be reached.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(3);

/// How long `tailscale` may take. A CLI that hangs must not hold up the code.
const CLI_TIMEOUT: Duration = Duration::from_secs(3);

/// Whom pairing talks to on the tailnet port, when it searches and when it
/// answers.
const POLICY: AddressPolicy = AddressPolicy::TailnetOnly;

/// What to do where UDP is blocked and the tailnet transport is off (spec
/// §6.1). Nothing here knows whether UDP is blocked, so it is an "if".
pub const UDP_BLOCKED_HINT: &str = "if a network on the way blocks UDP, install Tailscale on both \
     devices (https://tailscale.com/download) and run `entangle config set \
     mesh.tailscale.enabled true` on both";

/// The settings pairing uses.
#[derive(Clone, Debug)]
pub struct PairNetwork {
    /// The relays this node may use.
    pub relays: PairingRelays,
    /// Which key the endpoint that uses them must have.
    pub relay_key: RelayKey,
    /// Why pairing uses no relay, and what allows it (if it uses none).
    no_relays: NoRelays,
    /// The tailnet, if the `mesh.tailscale` transport is on.
    pub tailnet: Option<Tailnet>,
    /// The addresses in `[scheduler] bind` that fix a port: where the daemon
    /// listens.
    daemon_bind: Vec<SocketAddr>,
    /// The address with a relay that the running daemon gave.
    daemon_address: Option<String>,
}

/// Why pairing uses no relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoRelays {
    /// `"iroh"` is not in `[mesh] transports`.
    NoIroh,
    /// `[scheduler] relay = false`.
    Off,
    /// `config.toml` cannot be used.
    BadConfig,
}

impl PairNetwork {
    /// The settings in `~/.entangle/config.toml`, as they apply now. A file
    /// that cannot be used gives the most careful ones and a warning.
    pub async fn load() -> Self {
        let path = crate::config::config_path();
        match entangle_bin::config::load_config(&path) {
            Ok(cfg) => Self::now(&cfg).await,
            Err(e) => {
                eprintln!(
                    "warning: {} cannot be used ({e:#}); pairing uses direct addresses only",
                    path.display()
                );
                Self {
                    no_relays: NoRelays::BadConfig,
                    ..Self::from_config(&Config::default())
                }
            }
        }
    }

    /// The settings in `cfg`. While the daemon of this node runs, only an
    /// endpoint with a temporary key may use a relay
    /// ([`RelayKey::Temporary`]).
    pub async fn now(cfg: &Config) -> Self {
        let network = Self::from_config(cfg);
        if !network.relays.is_on() || !crate::daemon::is_in_use().await {
            return network;
        }
        let client = entangle_rpc::Client::new(crate::config::entangle_dir().join("sock"));
        let asked = client.diag_mesh(entangle_rpc::methods::DiagMeshParams {
            probe: false,
            probe_timeout_ms: 0,
        });
        let answer = tokio::time::timeout(DAEMON_TIMEOUT, asked).await;
        let addresses = match answer {
            Ok(Ok(report)) => report.endpoints.into_iter().map(|e| e.address).collect(),
            // It starts, stops, or is no daemon that answers. Then the other
            // device does not learn an address; the pairing works.
            _ => Vec::new(),
        };
        network.beside_daemon(addresses)
    }

    /// The settings while a daemon runs that is reachable at `addresses`.
    fn beside_daemon(self, addresses: Vec<String>) -> Self {
        let relayed = |a: &String| parse_node_addr(a).is_ok_and(|p| p.relay.is_some());
        Self {
            relay_key: RelayKey::Temporary,
            daemon_address: addresses.into_iter().find(relayed),
            ..self
        }
    }

    /// The settings in `cfg`.
    pub fn from_config(cfg: &Config) -> Self {
        let iroh = entangle_bin::remote::scheduler_transport_enabled(&cfg.mesh.transports);
        // Every URL was checked when the file was loaded.
        let relays = match cfg.scheduler.relays() {
            Ok(urls) => PairingRelays::from_settings(iroh, cfg.scheduler.relay, urls),
            Err(_) => PairingRelays::None,
        };
        let section = &cfg.mesh.tailscale;
        let tailnet = entangle_bin::tailscale::enabled(&cfg.mesh).then(|| Tailnet {
            cli: if section.tailscale_cli.is_empty() {
                "tailscale".to_owned()
            } else {
                section.tailscale_cli.clone()
            },
            bind_ip: section.bind_ip,
        });
        let mut daemon_bind = cfg.scheduler.bind_addrs(iroh).unwrap_or_default();
        daemon_bind.retain(|a| a.port() != 0);
        Self {
            relays,
            relay_key: RelayKey::Node,
            no_relays: match (iroh, cfg.scheduler.relay) {
                (false, _) => NoRelays::NoIroh,
                (true, false) => NoRelays::Off,
                (true, true) => NoRelays::BadConfig,
            },
            tailnet,
            daemon_bind,
            daemon_address: None,
        }
    }

    /// The relays in words, with the reason if there are none.
    pub fn describe_relays(&self) -> String {
        if self.relays.is_on() {
            let relays = self.relays.to_string();
            return match self.relay_key {
                RelayKey::Node => relays,
                RelayKey::Temporary => format!(
                    "{relays}, with a temporary key (the daemon of this device runs and keeps \
                     its own connection to a relay)"
                ),
            };
        }
        let why = match self.no_relays {
            NoRelays::NoIroh => "\"iroh\" is not in [mesh] transports",
            NoRelays::Off => "[scheduler] relay = false",
            NoRelays::BadConfig => "config.toml cannot be used",
        };
        format!("none, direct addresses only ({why})")
    }

    /// What allows relays, if none are used.
    pub fn relay_remedy(&self) -> Option<&'static str> {
        if self.relays.is_on() {
            return None;
        }
        Some(match self.no_relays {
            NoRelays::NoIroh => "`entangle config set mesh.iroh.enabled true` on both",
            NoRelays::Off => "`entangle config set scheduler.relay true` on both",
            NoRelays::BadConfig => "repair config.toml (`entangle config validate`)",
        })
    }

    /// [`PairNetwork::daemon_address`] for the pairing endpoint `endpoint`,
    /// which may take until `relay_by` to connect to its relay.
    pub async fn address_for_later(
        &self,
        endpoint: &MeshIroh,
        relay_by: tokio::time::Instant,
    ) -> Option<String> {
        if self.relay_key == RelayKey::Temporary {
            return self.daemon_address(&[]);
        }
        self.daemon_address(&addresses_with_relay(endpoint, relay_by).await)
    }

    /// Where the daemon of this device can be reached over a relay, to be sent
    /// to the other device: what a running daemon said, or else `pairing`, the
    /// addresses of the pairing endpoint, names the relay, and `[scheduler]
    /// bind` the port, if it is fixed. If not, only the relay part leads to
    /// the daemon. `None` without a relay.
    pub fn daemon_address(&self, pairing: &[String]) -> Option<String> {
        if self.relay_key == RelayKey::Temporary {
            // The pairing endpoint is not where the daemon is.
            return self.daemon_address.clone();
        }
        let relayed: Vec<IrohPeer> = pairing
            .iter()
            .filter_map(|a| parse_node_addr(a).ok())
            .filter(|p| p.relay.is_some())
            .collect();
        let own: Vec<SocketAddr> = relayed.iter().flat_map(IrohPeer::addrs).collect();
        let fixed = self.daemon_bind.iter().find_map(|bind| {
            let ip = if bind.ip().is_unspecified() {
                own.iter().find(|a| a.is_ipv4() == bind.is_ipv4())?.ip()
            } else {
                bind.ip()
            };
            Some(SocketAddr::new(ip, bind.port()))
        });
        let mut peer = relayed.into_iter().next()?;
        if let Some(addr) = fixed {
            peer.addr = addr.into();
        }
        Some(peer.to_node_addr())
    }

    /// The address the other device sent, if its relay may be used here.
    pub fn accept_address(&self, address: String) -> Option<String> {
        let relay = parse_node_addr(&address).ok()?.relay?;
        if self.relays.allows(&relay) {
            return Some(address);
        }
        eprintln!(
            "note: the other device can be reached over the relay {relay}, which this node may \
             not use (allowed: {}), so its address is not stored",
            self.relays
        );
        None
    }

    /// The relays of an endpoint that has the key of this node.
    pub fn relays_with_node_key(&self) -> PairingRelays {
        match self.relay_key {
            RelayKey::Node => self.relays.clone(),
            RelayKey::Temporary => PairingRelays::None,
        }
    }

    /// The key and the relays of the endpoint that dials `peer`, and the
    /// relays in words. A temporary key is only taken for an address that
    /// names a relay.
    pub fn dialing(
        &self,
        identity: &IdentityKeyPair,
        peer: &IrohPeer,
    ) -> (IdentityKeyPair, PairingRelays, String) {
        if self.relay_key == RelayKey::Node || !self.relays.is_on() {
            return (
                identity.clone(),
                self.relays.clone(),
                self.describe_relays(),
            );
        }
        if peer.relay.is_some() {
            let key = IdentityKeyPair::generate();
            return (key, self.relays.clone(), self.describe_relays());
        }
        let none = "none, the address of the other device names no relay".to_owned();
        (identity.clone(), PairingRelays::None, none)
    }

    /// Take a relay out of `peer` that this node may not use, and say so.
    pub fn restrict(&self, peer: &mut IrohPeer) {
        if let Some(url) = self.relays.restrict(peer) {
            eprintln!(
                "note: the address names the relay {url}, which this node may not use (it uses: \
                 {}); trying the direct address only",
                self.describe_relays()
            );
        }
    }
}

/// How pairing uses the tailnet.
#[derive(Clone, Debug)]
pub struct Tailnet {
    /// `[mesh.tailscale] tailscale-cli`, or `tailscale` on the `PATH`.
    cli: String,
    /// `[mesh.tailscale] bind-ip`.
    bind_ip: Option<IpAddr>,
}

/// What a device that shows a code offers on the tailnet.
pub struct Announced {
    /// Where the QUIC listener can be dialled on the tailnet.
    pub addresses: Vec<SocketAddr>,
    /// The beacon, or why other devices cannot find this one by searching.
    pub beacon: Result<TailnetBeacon, String>,
}

impl Tailnet {
    /// The state of the tailnet, or why it cannot be used: `tailscale` is
    /// missing, older than the supported minimum, or not connected.
    async fn status(&self) -> Result<TailscaleStatus, String> {
        let source = CliStatusSource::new(&self.cli).with_timeout(CLI_TIMEOUT);
        let (status, version) = tokio::join!(source.fetch_status(), source.fetch_version());
        let status = status.map_err(|e| e.to_string())?;
        check_versions(version.map_err(|e| e.to_string()), status.parsed_version())
            .map_err(|e| e.to_string())?;
        match status.classify() {
            TailnetState::Active => Ok(status),
            other => Err(format!("the tailnet is not active ({other})")),
        }
    }

    /// The devices of the tailnet that show a pairing code.
    pub async fn search(
        &self,
        local: PeerId,
        window: Duration,
    ) -> Result<Vec<PairingCandidate>, String> {
        let status = self.status().await?;
        discover_tailnet_hosts(local, &status, PAIRING_TAILNET_PORT, POLICY, window)
            .await
            .map_err(|e| e.to_string())
    }

    /// Let the devices of the tailnet find the QUIC listener on `quic`.
    pub async fn announce(
        &self,
        identity: &IdentityKeyPair,
        name: &str,
        quic: SocketAddr,
    ) -> Result<Announced, String> {
        let status = self.status().await?;
        let own = status.self_node.map(|n| n.ips).unwrap_or_default();
        let addresses = reachable(&own, quic);
        if addresses.is_empty() {
            return Err(format!(
                "the pairing endpoint on {quic} is not reachable at a tailnet address of this \
                 device"
            ));
        }
        let beacon = match beacon_ip(self.bind_ip, quic) {
            Ok(ip) => {
                let bind = SocketAddr::new(ip, PAIRING_TAILNET_PORT);
                TailnetBeacon::start(identity, name, quic.port(), bind, POLICY)
                    .await
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e),
        };
        Ok(Announced { addresses, beacon })
    }
}

/// The addresses in `own` at which a socket bound to `quic` can be dialled.
fn reachable(own: &[IpAddr], quic: SocketAddr) -> Vec<SocketAddr> {
    own.iter()
        .filter(|ip| is_tailnet_ip(**ip) && ip.is_ipv4() == quic.is_ipv4())
        .filter(|ip| quic.ip().is_unspecified() || quic.ip() == **ip)
        .map(|ip| SocketAddr::new(*ip, quic.port()))
        .collect()
}

/// Where the beacon listens: `[mesh.tailscale] bind-ip`, or every interface
/// (it answers tailnet addresses only). It leads to the QUIC listener, so it
/// must be of the same address family.
fn beacon_ip(configured: Option<IpAddr>, quic: SocketAddr) -> Result<IpAddr, String> {
    match configured {
        Some(ip) if ip.is_ipv4() == quic.is_ipv4() => Ok(ip),
        Some(ip) => Err(format!(
            "[mesh.tailscale] bind-ip = {ip} is of another address family than the pairing \
             endpoint on {quic}; use --bind"
        )),
        None if quic.is_ipv4() => Ok(Ipv4Addr::UNSPECIFIED.into()),
        None => Ok(Ipv6Addr::UNSPECIFIED.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_pairing::mesh::{pairing_transport_config, start_pairing_transport};
    use entangle_signing::IdentityKeyPair;

    fn network(toml: &str) -> PairNetwork {
        PairNetwork::from_config(&toml::from_str(toml).expect("a valid config"))
    }

    fn urls(n: &PairNetwork) -> (bool, Vec<String>) {
        let c = pairing_transport_config("127.0.0.1:0".parse().unwrap(), &n.relays);
        let urls = c.relay_urls.iter().map(ToString::to_string).collect();
        (c.allow_derp_relay, urls)
    }

    #[test]
    fn pairing_uses_the_relays_of_the_daemon() {
        // Nothing configured, only the LAN, or relays switched off: none,
        // also if relay_urls names some.
        for (toml, why) in [
            ("", "[mesh] transports"),
            ("[mesh]\ntransports = [\"local\"]\n", "[mesh] transports"),
            (
                "[mesh]\ntransports = [\"local\"]\n[scheduler]\nrelay_urls = [\"https://a.example\"]\n",
                "[mesh] transports",
            ),
            (
                "[mesh]\ntransports = [\"iroh\"]\n[scheduler]\nrelay = false\n\
                 relay_urls = [\"https://a.example\"]\n",
                "relay = false",
            ),
        ] {
            let n = network(toml);
            assert_eq!(urls(&n), (false, Vec::new()), "{toml}");
            let text = n.describe_relays();
            assert!(text.starts_with("none") && text.contains(why), "{text}");
            let fixed_by = if why.contains("relay = false") {
                "scheduler.relay"
            } else {
                "mesh.iroh.enabled"
            };
            assert!(n.relay_remedy().unwrap().contains(fixed_by), "{toml}");
        }

        let public = network("[mesh]\ntransports = [\"iroh\"]\n");
        assert_eq!(urls(&public), (true, Vec::new()));
        assert!(public.describe_relays().contains("n0"));
        assert_eq!(public.relay_remedy(), None);

        let own = network(
            "[mesh]\ntransports = [\"local\", \"iroh\"]\n\
             [scheduler]\nrelay_urls = [\"https://a.example\", \"https://b.example\"]\n",
        );
        let want = ["https://a.example/", "https://b.example/"].map(str::to_owned);
        assert_eq!(urls(&own), (true, want.to_vec()));
        for url in &want {
            assert!(own.describe_relays().contains(url));
        }
    }

    /// The daemon keeps its place at the relay: no endpoint with the key of
    /// the node uses one, and pairing passes on what the daemon answered.
    #[test]
    fn a_running_daemon_keeps_the_relay() {
        let key = "ab".repeat(32);
        let relayed = format!("{key}@10.0.0.2:41641?relay=https://a.example/");
        let direct = format!("{key}@10.0.0.2:41641");
        let n = network("[mesh]\ntransports = [\"iroh\"]\n")
            .beside_daemon(vec![direct.clone(), relayed.clone()]);
        assert_eq!(n.relays_with_node_key(), PairingRelays::None);
        assert_eq!(n.relay_remedy(), None);
        let text = n.describe_relays();
        assert!(
            text.contains("n0") && text.contains("temporary key"),
            "{text}"
        );
        let pairing = [format!(
            "{}@10.0.0.2:7000?relay=https://a.example/",
            "cd".repeat(32)
        )];
        assert_eq!(n.daemon_address(&pairing), Some(relayed.clone()));

        // Dialling: a temporary key for the relay, else the node key and none.
        let id = IdentityKeyPair::generate();
        let own = *id.public().as_bytes();
        let (with, without) = (
            parse_node_addr(&relayed).unwrap(),
            parse_node_addr(&direct).unwrap(),
        );
        let (key, relays, _) = n.dialing(&id, &with);
        assert_ne!(*key.public().as_bytes(), own);
        assert_eq!(relays, PairingRelays::Public);
        let (key, relays, text) = n.dialing(&id, &without);
        assert_eq!(*key.public().as_bytes(), own);
        assert_eq!(relays, PairingRelays::None);
        assert!(text.starts_with("none"), "{text}");
        let alone = network("[mesh]\ntransports = [\"iroh\"]\n");
        assert_eq!(alone.relays_with_node_key(), PairingRelays::Public);
        let (key, relays, _) = alone.dialing(&id, &with);
        assert_eq!(*key.public().as_bytes(), own);
        assert_eq!(relays, PairingRelays::Public);

        let public = entangle_mesh_iroh::public_relays()[0].to_string();
        let given = relayed.replace("https://a.example/", &public);
        assert!(n.accept_address(given).is_some());

        let silent = network("[mesh]\ntransports = [\"iroh\"]\n").beside_daemon(vec![direct]);
        // Never the address of the endpoint with the temporary key.
        assert_eq!(silent.daemon_address(&pairing), None);
    }

    #[test]
    fn addresses_for_later_name_the_daemons_port_and_an_allowed_relay() {
        let key = "ab".repeat(32);
        let shown = [
            format!("{key}@10.0.0.2:7000?relay=https://a.example/"),
            format!("{key}@127.0.0.1:7000?relay=https://a.example/"),
        ];
        let iroh = "[mesh]\ntransports = [\"iroh\"]\n[scheduler]\n";
        let at = |bind: &str| {
            network(&format!("{iroh}bind = {bind}\n"))
                .daemon_address(&shown)
                .unwrap()
        };
        let relay = "?relay=https://a.example/";
        assert_eq!(at("'0.0.0.0:0'"), shown[0]);
        assert_eq!(
            at("'0.0.0.0:41641'"),
            format!("{key}@10.0.0.2:41641{relay}")
        );
        assert_eq!(
            at("'10.9.9.9:41641'"),
            format!("{key}@10.9.9.9:41641{relay}")
        );
        // A list of both families, and one without an address of this device.
        let both = at("['[::]:41642', '0.0.0.0:41641']");
        assert_eq!(both, format!("{key}@10.0.0.2:41641{relay}"));
        assert_eq!(at("'[::]:41641'"), shown[0]);
        let direct = [format!("{key}@10.0.0.2:7000")];
        assert_eq!(network(iroh).daemon_address(&direct), None);

        // What is received is kept only if this node may use the relay.
        let kept = |toml: &str| network(toml).accept_address(shown[0].clone());
        assert!(kept(iroh).is_none(), "not one of the public relays");
        assert!(kept(&format!("{iroh}relay_urls = [\"https://a.example\"]")).is_some());
        assert!(kept(&format!("{iroh}relay_urls = [\"https://b.example\"]")).is_none());
        assert!(kept(&format!("{iroh}relay = false")).is_none());
        assert!(kept("").is_none());
    }

    /// A host of the LAN is neither answered nor asked over the port for the
    /// tailnet.
    #[test]
    fn only_tailnet_addresses_are_answered_and_asked() {
        assert_eq!(POLICY, AddressPolicy::TailnetOnly);
    }

    #[test]
    fn the_tailnet_is_used_only_if_the_transport_is_on() {
        for (toml, on) in [
            ("", false),
            ("[mesh]\ntransports = [\"tailscale\"]\n", false),
            ("[mesh.tailscale]\nenabled = true\n", false),
            (
                "[mesh]\ntransports = [\"tailscale\"]\n[mesh.tailscale]\nenabled = true\n",
                true,
            ),
        ] {
            assert_eq!(network(toml).tailnet.is_some(), on, "{toml}");
        }
    }

    #[test]
    fn only_tailnet_addresses_that_reach_the_listener_are_shown() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let own = [
            ip("100.101.102.103"),
            ip("fd7a:115c:a1e0::1"),
            ip("192.168.1.2"),
        ];
        assert_eq!(
            reachable(&own, at("0.0.0.0:5000")),
            [at("100.101.102.103:5000")]
        );
        assert_eq!(
            reachable(&own, at("[::]:5000")),
            [at("[fd7a:115c:a1e0::1]:5000")]
        );
        assert_eq!(
            reachable(&own, at("100.101.102.103:5000")),
            [at("100.101.102.103:5000")]
        );
        for elsewhere in ["127.0.0.1:5000", "192.168.1.2:5000", "100.64.0.9:5000"] {
            assert!(reachable(&own, at(elsewhere)).is_empty(), "{elsewhere}");
        }

        let v4 = at("0.0.0.0:5000");
        assert_eq!(beacon_ip(None, v4), Ok(ip("0.0.0.0")));
        assert_eq!(beacon_ip(None, at("[::]:5000")), Ok(ip("::")));
        assert_eq!(beacon_ip(Some(own[0]), v4), Ok(own[0]));
        assert!(beacon_ip(Some(own[1]), v4).is_err());
    }

    /// The endpoint itself, not only its config: without a relay none is ever
    /// chosen, and the address a user copies names none.
    #[tokio::test]
    async fn an_endpoint_without_relays_has_no_relay_in_its_address() {
        let n = network("[mesh]\ntransports = [\"iroh\"]\n[scheduler]\nrelay = false\n");
        let id = IdentityKeyPair::generate();
        let t = start_pairing_transport(&id, "127.0.0.1:0".parse().unwrap(), &n.relays)
            .await
            .unwrap();
        assert!(!t.config().allow_derp_relay);
        assert_eq!(t.relay_url(), None);
        assert!(t
            .node_addrs_with_relay()
            .iter()
            .all(|a| !a.contains("relay")));
    }
}
