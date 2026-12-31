//! `[compute.peers] trusted` for the commands that read it without the
//! daemon: `doctor`, `compute stream` and `compute dispatch --allow-local`.

use anyhow::Context as _;
use entangle_peers::correctness::{self, Usable};
use entangle_peers::PeerStore;
use entangle_types::peer_id::PeerId;

use crate::config;

/// The entries of the config list that count now, and the others with the
/// reason. `own` is the id of this node.
pub fn usable(own: &PeerId) -> anyhow::Result<Usable> {
    let path = config::config_path();
    let listed = entangle_bin::config::load_config(&path)
        .and_then(|config| Ok(config.compute.policy()?))
        .with_context(|| format!("loading {}", path.display()))?
        .trusted;
    if listed.is_empty() {
        return Ok(Usable::default());
    }
    let store = PeerStore::open(config::entangle_dir().join("peers.toml"))?;
    Ok(correctness::usable(&listed, &store, own))
}
