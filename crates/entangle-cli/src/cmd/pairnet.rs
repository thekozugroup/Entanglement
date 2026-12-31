//! What `config.toml` says about the network, as far as pairing needs it.
//!
//! Pairing opens its own endpoints and works without a daemon, but it obeys
//! the settings of this node: a relay is contacted only if the daemon would
//! contact it.

use entangle_bin::config::Config;
use entangle_pairing::mesh::{IrohPeer, PairingRelays};

/// The settings pairing uses.
#[derive(Clone, Debug)]
pub struct PairNetwork {
    /// The relays the QUIC endpoint may use.
    pub relays: PairingRelays,
    /// Why there are none (empty if there are some).
    no_relays: String,
}

impl PairNetwork {
    /// The settings in `~/.entangle/config.toml`. A file that cannot be used
    /// gives the most careful ones and a warning.
    pub fn load() -> Self {
        let path = crate::config::config_path();
        match entangle_bin::config::load_config(&path) {
            Ok(cfg) => Self::from_config(&cfg),
            Err(e) => {
                eprintln!(
                    "warning: {} cannot be used ({e:#}); pairing uses direct addresses only",
                    path.display()
                );
                Self {
                    relays: PairingRelays::None,
                    no_relays: "config.toml cannot be used".into(),
                }
            }
        }
    }

    /// The settings in `cfg`.
    pub fn from_config(cfg: &Config) -> Self {
        let iroh = entangle_bin::remote::scheduler_transport_enabled(&cfg.mesh.transports);
        // Every URL was checked when the file was loaded.
        let (relays, no_relays) = match cfg.scheduler.relays() {
            Ok(urls) => {
                let relays = PairingRelays::from_settings(iroh, cfg.scheduler.relay, urls);
                let why = match (iroh, cfg.scheduler.relay) {
                    (false, _) => "\"iroh\" is not in [mesh] transports",
                    (true, false) => "[scheduler] relay = false",
                    (true, true) => "",
                };
                (relays, why.to_owned())
            }
            Err(e) => (
                PairingRelays::None,
                format!("[scheduler] relay_urls cannot be used: {e}"),
            ),
        };
        Self { relays, no_relays }
    }

    /// The relays in words, with the setting that turns them off.
    pub fn describe_relays(&self) -> String {
        if self.relays.is_on() {
            self.relays.to_string()
        } else {
            format!("none, direct addresses only ({})", self.no_relays)
        }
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
        }

        let public = network("[mesh]\ntransports = [\"iroh\"]\n");
        assert_eq!(urls(&public), (true, Vec::new()));
        assert!(public.describe_relays().contains("n0"));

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
