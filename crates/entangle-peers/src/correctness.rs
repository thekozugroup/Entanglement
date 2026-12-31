//! Which of the nodes that `[compute.peers] trusted` lists may be trusted for
//! correct results.
//!
//! The list alone trusts nobody. An entry counts only while its peer may also
//! run work ([`TrustLevel::may_execute`]), so revoking a peer takes it out of
//! both. This node counts as itself.

use std::fmt;

use entangle_types::peer_id::PeerId;

use crate::{PeerStore, TrustLevel};

/// Why an entry of the list does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    /// `peers.toml` does not have the peer.
    NotPaired,
    /// The peer is paired at a level that may not run work.
    Level(TrustLevel),
    /// `peers.toml` cannot be used, so no entry counts.
    StoreUnusable,
}

impl fmt::Display for Ignored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPaired => f.write_str("not paired"),
            Self::Level(TrustLevel::Revoked) => f.write_str("revoked"),
            Self::Level(_) => f.write_str("paired as an observer, which may not run work"),
            Self::StoreUnusable => f.write_str("peers.toml cannot be used"),
        }
    }
}

/// The entries of the list that count now, and those that do not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usable {
    /// Trusted for correct results, in the order of the list.
    pub peers: Vec<PeerId>,
    /// The other entries, each with the reason.
    pub ignored: Vec<(PeerId, Ignored)>,
}

/// Compare the list with `store`. `own` is the id of this node.
pub fn usable(listed: &[PeerId], store: &PeerStore, own: &PeerId) -> Usable {
    let mut result = Usable::default();
    let known = store.current();
    for id in listed {
        let ignored = match &known {
            Err(_) => Some(Ignored::StoreUnusable),
            Ok(_) if id == own => None,
            Ok(peers) => match peers.peers.get(id) {
                None => Some(Ignored::NotPaired),
                Some(peer) if peer.trust.may_execute() => None,
                Some(peer) => Some(Ignored::Level(peer.trust)),
            },
        };
        match ignored {
            None if result.peers.contains(id) => {}
            None => result.peers.push(*id),
            Some(why) => result.ignored.push((*id, why)),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrustedPeer;

    fn id(n: u8) -> PeerId {
        PeerId::from_public_key_bytes(&[n; 32])
    }

    fn peer(n: u8, trust: TrustLevel) -> TrustedPeer {
        let mut p = TrustedPeer::new(id(n), format!("{n:02x}").repeat(32), format!("p{n}"));
        p.trust = trust;
        p
    }

    #[test]
    fn only_a_listed_peer_that_may_run_work_counts() {
        let store = PeerStore::new();
        for (n, trust) in [
            (1, TrustLevel::Trusted),
            (2, TrustLevel::Observer),
            (3, TrustLevel::Revoked),
            (5, TrustLevel::Trusted),
        ] {
            store.add(peer(n, trust)).unwrap();
        }
        let own = id(9);
        let listed = [id(1), id(2), id(3), id(4), own, id(1)];
        let got = usable(&listed, &store, &own);
        assert_eq!(got.peers, [id(1), own]);
        assert_eq!(
            got.ignored,
            [
                (id(2), Ignored::Level(TrustLevel::Observer)),
                (id(3), Ignored::Level(TrustLevel::Revoked)),
                (id(4), Ignored::NotPaired),
            ]
        );
        store.revoke(&id(1)).unwrap();
        assert_eq!(usable(&listed, &store, &own).peers, [own]);
    }

    #[test]
    fn no_entry_counts_while_the_peer_file_cannot_be_used() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        store.add(peer(1, TrustLevel::Trusted)).unwrap();
        let own = id(9);
        let listed = [id(1), own];
        assert_eq!(usable(&listed, &store, &own).peers, listed);
        std::fs::write(&path, "this is not TOML [").unwrap();
        let got = usable(&listed, &store, &own);
        assert!(got.peers.is_empty(), "{got:?}");
        assert_eq!(got.ignored.len(), 2);
        assert_eq!(got.ignored[1], (own, Ignored::StoreUnusable));
    }
}
