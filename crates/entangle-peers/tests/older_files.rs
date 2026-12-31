//! The peer list and the revocation set of an earlier release.
//! `tests/fixtures/biscuit6-dalek2/README.md` says how they were made.

use entangle_biscuits::templates::{self, Operation, RequestVerifier};
use entangle_peers::{PeerStore, RevocationStore};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

/// The node paired twice with one peer: the token it issued first is revoked,
/// the second one is not.
#[test]
fn older_peers_and_revocations_decide_as_before() {
    let fixtures = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/biscuit6-dalek2/state/"
    );
    let dir = tempfile::tempdir().unwrap();
    for file in ["peers.toml", "revoked-tokens.toml"] {
        std::fs::copy(format!("{fixtures}{file}"), dir.path().join(file)).unwrap();
    }
    let peers = PeerStore::open(dir.path().join("peers.toml")).unwrap();
    let revoked = RevocationStore::open(dir.path().join("revoked-tokens.toml")).unwrap();
    let issued = std::fs::read(format!("{fixtures}issued-tokens.json")).unwrap();
    let issued: Vec<String> = serde_json::from_slice(&issued).unwrap();
    let issued: Vec<Vec<u8>> = issued.iter().map(|t| hex::decode(t).unwrap()).collect();
    assert_eq!(issued.len(), 2);

    let node = *IdentityKeyPair::from_seed(&[0x11; 32]).public().as_bytes();
    let peer = *IdentityKeyPair::from_seed(&[0x22; 32]).public().as_bytes();
    let [node_id, peer_id] = [node, peer].map(|key| PeerId::from_public_key_bytes(&key));

    // The stored token is presented to the peer and verifies there.
    let record = peers.get(&peer_id).unwrap();
    let (token, root) = record.presentable_token().unwrap();
    assert_eq!(root, peer);
    let now = templates::now_unix_secs();
    templates::verify_mesh_peer_grant(&token, &peer, node_id, now).unwrap();

    // The recorded revocation ids are the ids of the second token.
    let revoked_ids = |token: &[u8]| {
        let request = templates::present_for_request(token, &node, [1; 32], now).unwrap();
        let verifier = RequestVerifier::new(&node).unwrap();
        let verified = verifier
            .verify_at(
                &request,
                peer_id,
                [1; 32],
                Operation::Stream {
                    requests_gpu: false,
                },
                now,
            )
            .unwrap();
        revoked.any_revoked(&verified.revocation_ids).unwrap()
    };
    assert!(revoked_ids(&issued[0]));
    assert!(!revoked_ids(&issued[1]));
    let grant = templates::verify_mesh_peer_grant(&issued[1], &node, peer_id, now).unwrap();
    assert_eq!(grant.revocation_ids, record.issued_revocation_ids());

    peers.remove_revoking(&peer_id, &revoked).unwrap();
    assert!(revoked_ids(&issued[1]));
}
