//! The nodes of a `trusted-executor` task: those that the command line names,
//! and `[compute.peers] trusted` for the commands that read it without the
//! daemon (`doctor`, `compute stream` and `compute dispatch --allow-local`).

use anyhow::Context as _;
use entangle_bin::compute_config::ComputePolicy;
use entangle_peers::correctness::{self, Usable};
use entangle_peers::PeerStore;
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

use crate::config;

/// The value of `--integrity` that needs nodes.
pub const POLICY: &str = "trusted-executor";

/// Split `--integrity trusted-executor=<id>,<id>` into the policy and the
/// text of the ids, if it has one.
pub fn split_policy(integrity: &str) -> (&str, Option<&str>) {
    match integrity.split_once('=') {
        Some((POLICY, ids)) => (POLICY, Some(ids)),
        _ => (integrity, None),
    }
}

/// The nodes in `--integrity trusted-executor=<id>,<id>` and `--allow`.
pub fn named(integrity: Option<&str>, allow: &[String]) -> anyhow::Result<Vec<PeerId>> {
    let ids = integrity.and_then(|i| split_policy(i).1);
    let mut nodes: Vec<PeerId> = Vec::new();
    let texts = ids.into_iter().flat_map(|ids| ids.split(','));
    for text in texts.chain(allow.iter().map(String::as_str)) {
        let id = PeerId::from_hex(text.trim()).map_err(|e| {
            anyhow::anyhow!("invalid --allow or trusted-executor peer id '{text}': {e}")
        })?;
        if !nodes.contains(&id) {
            nodes.push(id);
        }
    }
    Ok(nodes)
}

/// The id of this node. Without an identity it is one that no node has.
pub fn own_id() -> PeerId {
    let key = std::fs::read_to_string(config::identity_path())
        .ok()
        .and_then(|pem| IdentityKeyPair::from_pem(&pem).ok())
        .map_or([0; 32], |key| *key.public().as_bytes());
    PeerId::from_public_key_bytes(&key)
}

/// The `[compute]` section of the config file.
pub fn compute_policy() -> anyhow::Result<ComputePolicy> {
    let path = config::config_path();
    entangle_bin::config::load_config(&path)
        .and_then(|config| Ok(config.compute.policy()?))
        .with_context(|| format!("loading {}", path.display()))
}

/// The entries of the config list that count now, and the others with the
/// reason.
pub fn usable() -> anyhow::Result<Usable> {
    let listed = compute_policy()?.trusted;
    if listed.is_empty() {
        return Ok(Usable::default());
    }
    let store = PeerStore::open(config::entangle_dir().join("peers.toml"))?;
    Ok(correctness::usable(&listed, &store, &own_id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_come_from_the_policy_and_from_allow() {
        let id = |n: u8| PeerId::from_public_key_bytes(&[n; 32]);
        let policy = format!("trusted-executor={},{}", id(1).to_hex(), id(2).to_hex());
        assert_eq!(split_policy(&policy).0, POLICY);
        assert_eq!(split_policy("none=x"), ("none=x", None));
        let allow = [id(3).to_hex(), id(1).to_hex()];
        assert_eq!(named(Some(&policy), &allow).unwrap(), [id(1), id(2), id(3)]);
        assert_eq!(named(Some(POLICY), &[]).unwrap(), []);
        for bad in ["trusted-executor=", "trusted-executor=desk"] {
            assert!(named(Some(bad), &[]).is_err(), "{bad}");
        }
    }
}
