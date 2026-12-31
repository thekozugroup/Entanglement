//! `[compute]` — whose results this node trusts, which tasks it does not
//! take, and what it offers besides its hardware (spec §7.1, §7.5).

use std::collections::BTreeMap;

use entangle_peers::correctness::{self, Ignored, Usable};
use entangle_peers::PeerStore;
use entangle_scheduler::{RefusedMetric, MAX_REFUSED_METRICS};
use entangle_types::peer_id::PeerId;
use entangle_types::resource::validate_custom;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// The most entries of `[compute.peers] trusted`.
pub const MAX_TRUSTED_EXECUTORS: usize = 256;

/// `[compute]`.
///
/// ```toml
/// [compute]
/// refuse_metrics = ["<publisher>/<name>"]   # or with "@<version>"
///
/// [compute.peers]
/// trusted = ["<peer-id>"]     # whose results count as correct
///
/// [compute.resources]         # custom resources that this node offers
/// scanner = 1
/// ```
///
/// A malformed value stops the daemon (`ENTANGLE-E0223`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ComputeSection {
    /// Metrics (`semantic-equivalent`) whose tasks this node refuses.
    pub refuse_metrics: Vec<String>,
    /// `[compute.peers]`.
    pub peers: ComputePeers,
    /// Custom resources, as an amount per name.
    pub resources: BTreeMap<String, f32>,
}

/// `[compute.peers]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ComputePeers {
    /// Peer ids of the nodes that `trusted-executor` uses when a task names
    /// none. An entry counts only while the peer is also trusted to run work.
    pub trusted: Vec<String>,
}

/// `[compute]` in checked form.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ComputePolicy {
    /// Parsed `refuse_metrics`.
    pub refused_metrics: Vec<RefusedMetric>,
    /// Parsed `peers.trusted`.
    pub trusted: Vec<PeerId>,
    /// `resources`.
    pub custom: BTreeMap<String, f32>,
}

/// A value of `[compute]` that the daemon does not accept.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("ENTANGLE-E0223: [compute] {key}: {why}")]
pub struct ComputeConfigError {
    key: &'static str,
    why: String,
}

impl ComputeSection {
    /// Check every value.
    pub fn policy(&self) -> Result<ComputePolicy, ComputeConfigError> {
        let at = |key: &'static str| move |why: String| ComputeConfigError { key, why };
        let limit = |key: &'static str, len: usize, most: usize| {
            if len > most {
                Err(at(key)(format!(
                    "{len} entries, at most {most} are possible"
                )))
            } else {
                Ok(())
            }
        };
        limit(
            "refuse_metrics",
            self.refuse_metrics.len(),
            MAX_REFUSED_METRICS,
        )?;
        limit(
            "peers.trusted",
            self.peers.trusted.len(),
            MAX_TRUSTED_EXECUTORS,
        )?;
        validate_custom(&self.resources).map_err(|e| at("resources")(e.to_string()))?;
        Ok(ComputePolicy {
            refused_metrics: self
                .refuse_metrics
                .iter()
                .map(|m| m.parse())
                .collect::<Result<_, _>>()
                .map_err(at("refuse_metrics"))?,
            trusted: self
                .peers
                .trusted
                .iter()
                .map(|id| PeerId::from_hex(id).map_err(|e| format!("{id:?} is not a peer id: {e}")))
                .collect::<Result<_, _>>()
                .map_err(at("peers.trusted"))?,
            custom: self.resources.clone(),
        })
    }
}

/// The nodes whose results this node trusts: `[compute.peers] trusted`,
/// compared with the peer store each time it is asked for.
#[derive(Debug, Default)]
pub struct TrustedExecutors {
    listed: Vec<PeerId>,
    /// The ignored entries that are in the log.
    logged: Mutex<Vec<(PeerId, Ignored)>>,
}

impl TrustedExecutors {
    /// The nodes of the config list.
    pub fn new(listed: Vec<PeerId>) -> Self {
        Self {
            listed,
            logged: Mutex::default(),
        }
    }

    /// The entries that count now. Those that do not are written to the log
    /// when they change.
    pub fn usable(&self, store: &PeerStore, own: &PeerId) -> Vec<PeerId> {
        let Usable { peers, ignored } = correctness::usable(&self.listed, store, own);
        let mut logged = self.logged.lock();
        if *logged != ignored {
            for (peer, why) in ignored.iter().filter(|entry| !logged.contains(entry)) {
                tracing::warn!(
                    peer = %peer, reason = %why,
                    "an entry of compute.peers.trusted is ignored"
                );
            }
            *logged = ignored;
        }
        peers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn load(text: &str) -> Result<ComputePolicy, String> {
        let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        config.validate().map_err(|e| format!("{e:#}"))?;
        config.compute.policy().map_err(|e| e.to_string())
    }

    #[test]
    fn the_section_is_optional_and_every_key_is_read() {
        assert_eq!(load("").unwrap(), ComputePolicy::default());
        let peer = PeerId::from_public_key_bytes(&[7; 32]);
        let policy = load(&format!(
            "[compute]\nrefuse_metrics = [\"{ID}/bleu\", \"{ID}/other@1.0.0\"]\n\
             [compute.peers]\ntrusted = [\"{}\"]\n\
             [compute.resources]\nscanner = 1\n\"lab.licence\" = 2.5\n",
            peer.to_hex()
        ))
        .unwrap();
        assert_eq!(policy.refused_metrics.len(), 2);
        assert_eq!(policy.trusted, [peer]);
        assert_eq!(policy.custom["scanner"], 1.0);
        assert_eq!(policy.custom["lab.licence"], 2.5);
    }

    #[test]
    fn a_value_that_cannot_be_used_stops_the_daemon() {
        let many = format!("trusted = [{}]", format!("\"{ID}\",").repeat(257));
        for bad in [
            "[compute.peers]\ntrusted = [\"nobody\"]".to_owned(),
            format!("[compute.peers]\n{many}"),
            "[compute]\nrefuse_metrics = [\"bleu\"]".to_owned(),
            "[compute.resources]\nscanner = -1".to_owned(),
            "[compute.resources]\nscanner = nan".to_owned(),
            "[compute.resources]\nscanner = 1e300".to_owned(),
            "[compute.resources]\n\"a b\" = 1".to_owned(),
        ] {
            let err = load(&bad).unwrap_err();
            assert!(err.contains("ENTANGLE-E0223"), "{bad}: {err}");
        }
        assert!(load("[compute]\ntrusted = []").is_err(), "an unknown key");
    }

    #[test]
    fn a_revoked_peer_leaves_the_list_without_a_restart() {
        use entangle_peers::TrustedPeer;
        let own = PeerId::from_public_key_bytes(&[1; 32]);
        let peer = PeerId::from_public_key_bytes(&[2; 32]);
        let store = PeerStore::new();
        let executors = TrustedExecutors::new(vec![peer]);
        assert!(executors.usable(&store, &own).is_empty(), "not paired");
        store
            .add(TrustedPeer::new(peer, "02".repeat(32), "p".into()))
            .unwrap();
        assert_eq!(executors.usable(&store, &own), [peer]);
        store.revoke(&peer).unwrap();
        assert!(executors.usable(&store, &own).is_empty());
    }
}
