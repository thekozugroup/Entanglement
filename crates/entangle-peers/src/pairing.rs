//! Recording a pairing step by step, so that no capability token this node
//! hands out is ever unrecorded.
//!
//! 1. [`PeerStore::begin_pairing`] records the revocation ids of the token
//!    **before** it is sent.
//! 2. [`PeerStore::add_paired`] stores the peer when both sides are done, or
//!    [`PeerStore::abort_pairing`] revokes the token and undoes step 1.
//!
//! If the process dies in between, the ids are still in `peers.toml`. A peer
//! that was not known before is then listed as [`TrustLevel::Revoked`] with
//! the note [`PENDING_NOTE`]: it may not connect, and `entangle peers remove`
//! or the next pairing with it revokes the token.

use entangle_types::peer_id::PeerId;

use crate::errors::PeerStoreError;
use crate::peer::{TrustLevel, TrustedPeer};
use crate::revocations::RevocationStore;
use crate::store::PeerStore;

/// The note of a peer whose first pairing has begun and not ended.
pub const PENDING_NOTE: &str = "pairing not finished";

impl PeerStore {
    /// Record `issued`, the revocation ids of the token this node is about to
    /// send to `peer`. Send the token only if this succeeds.
    ///
    /// A known peer keeps its trust level and its tokens: only the ids are
    /// added to its record, so a pairing that fails before
    /// [`PeerStore::add_paired`] does not break the one that works.
    /// `add_paired` revokes the tokens issued before. If the other device then
    /// does not store its side, the two must be paired again.
    pub fn begin_pairing(
        &self,
        peer: &TrustedPeer,
        issued: &[Vec<u8>],
    ) -> Result<(), PeerStoreError> {
        self.locked_mutate(|list| {
            let record = list.peers.entry(peer.peer_id).or_insert_with(|| {
                let mut pending = peer.clone().with_tokens(None, &[]);
                pending.trust = TrustLevel::Revoked;
                pending.note = PENDING_NOTE.to_owned();
                pending
            });
            for id in issued.iter().map(hex::encode) {
                if !record.issued_token_revocation_ids.contains(&id) {
                    record.issued_token_revocation_ids.push(id);
                }
            }
            Ok(())
        })
    }

    /// Revoke `issued` and undo what [`PeerStore::begin_pairing`] recorded.
    ///
    /// The ids are revoked first: if that fails, they stay recorded, and
    /// `entangle peers remove` can still revoke them. A record that is gone
    /// already is not an error.
    pub fn abort_pairing(
        &self,
        peer_id: &PeerId,
        issued: &[Vec<u8>],
        revocations: &RevocationStore,
    ) -> Result<(), PeerStoreError> {
        revocations.revoke(issued, peer_id, "pairing not finished")?;
        self.locked_mutate(|list| {
            let Some(record) = list.peers.get_mut(peer_id) else {
                return Ok(());
            };
            let dead: Vec<String> = issued.iter().map(hex::encode).collect();
            record
                .issued_token_revocation_ids
                .retain(|id| !dead.contains(id));
            // Ids that are left belong to another pairing that has not ended.
            if record.trust == TrustLevel::Revoked
                && record.note == PENDING_NOTE
                && record.issued_token_revocation_ids.is_empty()
            {
                list.peers.remove(peer_id);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocations::REVOCATIONS_FILE;

    fn peer(seed: u8) -> TrustedPeer {
        let key = [seed; 32];
        TrustedPeer::new(
            PeerId::from_public_key_bytes(&key),
            hex::encode(key),
            "p".into(),
        )
    }

    fn stores(dir: &tempfile::TempDir) -> (PeerStore, RevocationStore) {
        (
            PeerStore::open(dir.path().join("peers.toml")).unwrap(),
            RevocationStore::open(dir.path().join(REVOCATIONS_FILE)).unwrap(),
        )
    }

    #[test]
    fn begin_pairing_of_a_new_peer_does_not_let_it_connect() {
        let dir = tempfile::tempdir().unwrap();
        let (store, revocations) = stores(&dir);
        let p = peer(1).with_tokens(Some(&[9]), &[vec![8]]);
        store.begin_pairing(&p, &[vec![1], vec![2]]).unwrap();

        // Read back from the file, as another process does.
        let (store, _) = stores(&dir);
        let record = store.get(&p.peer_id).expect("the ids are recorded");
        assert!(!store.may_connect(&p.peer_id) && !store.may_execute(&p.peer_id));
        assert_eq!(store.trusted_count(), 0);
        assert_eq!(record.issued_revocation_ids(), [vec![1], vec![2]]);
        assert_eq!(record.capability_token, None);
        assert_eq!(record.note, PENDING_NOTE);

        // Left like this by a crash, the token can still be revoked by hand.
        store.remove_revoking(&p.peer_id, &revocations).unwrap();
        assert!(revocations.any_revoked(&[vec![1]]).unwrap());
        assert!(revocations.any_revoked(&[vec![2]]).unwrap());
    }

    #[test]
    fn begin_pairing_keeps_the_working_token_of_a_known_peer() {
        let dir = tempfile::tempdir().unwrap();
        let (store, revocations) = stores(&dir);
        let known = peer(2).with_tokens(Some(&[7]), &[vec![10]]);
        store.add_paired(known.clone(), &revocations).unwrap();
        store.begin_pairing(&peer(2), &[vec![20]]).unwrap();
        let record = store.get(&known.peer_id).unwrap();
        assert!(store.may_execute(&known.peer_id));
        assert_eq!(record.capability_token_bytes(), Some(vec![7]));
        assert_eq!(record.issued_revocation_ids(), [vec![10], vec![20]]);

        // The pairing ends well: the old token is superseded, the new lives.
        let again = peer(2).with_tokens(Some(&[8]), &[vec![20]]);
        store.add_paired(again, &revocations).unwrap();
        assert!(revocations.any_revoked(&[vec![10]]).unwrap());
        assert!(!revocations.any_revoked(&[vec![20]]).unwrap());
    }

    #[test]
    fn abort_pairing_revokes_the_ids_and_removes_the_placeholder() {
        let dir = tempfile::tempdir().unwrap();
        let (store, revocations) = stores(&dir);
        let id = peer(3).peer_id;
        store.begin_pairing(&peer(3), &[vec![1]]).unwrap();
        store.begin_pairing(&peer(3), &[vec![2]]).unwrap();
        store.abort_pairing(&id, &[vec![1]], &revocations).unwrap();
        assert!(revocations.any_revoked(&[vec![1]]).unwrap());
        let left = store.get(&id).expect("the other pairing still runs");
        assert_eq!(left.issued_revocation_ids(), [vec![2]]);

        store.abort_pairing(&id, &[vec![2]], &revocations).unwrap();
        assert!(store.get(&id).is_none());
        store.abort_pairing(&id, &[vec![2]], &revocations).unwrap();
    }

    #[test]
    fn abort_pairing_keeps_a_known_peer() {
        let dir = tempfile::tempdir().unwrap();
        let (store, revocations) = stores(&dir);
        let known = peer(4).with_tokens(Some(&[7]), &[vec![10]]);
        store.add_paired(known.clone(), &revocations).unwrap();
        store.begin_pairing(&peer(4), &[vec![20]]).unwrap();
        store
            .abort_pairing(&known.peer_id, &[vec![20]], &revocations)
            .unwrap();
        assert_eq!(store.get(&known.peer_id), Some(known));
        assert!(revocations.any_revoked(&[vec![20]]).unwrap());
        assert!(!revocations.any_revoked(&[vec![10]]).unwrap());

        // A peer the operator revoked is not a placeholder.
        store.revoke(&peer(4).peer_id).unwrap();
        store.begin_pairing(&peer(4), &[vec![30]]).unwrap();
        store
            .abort_pairing(&peer(4).peer_id, &[vec![10], vec![30]], &revocations)
            .unwrap();
        assert!(store.get(&peer(4).peer_id).is_some());
    }

    #[test]
    fn begin_pairing_fails_on_a_damaged_file() {
        let dir = tempfile::tempdir().unwrap();
        let (store, revocations) = stores(&dir);
        let path = dir.path().join("peers.toml");
        std::fs::write(&path, "[[peer]\nnot toml").unwrap();
        assert!(store.begin_pairing(&peer(5), &[vec![1]]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"[[peer]\nnot toml");

        // Aborting then still revokes.
        assert!(store
            .abort_pairing(&peer(5).peer_id, &[vec![1]], &revocations)
            .is_err());
        assert!(revocations.any_revoked(&[vec![1]]).unwrap());
    }
}
