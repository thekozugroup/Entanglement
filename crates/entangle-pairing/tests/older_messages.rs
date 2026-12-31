//! The signed messages of a pairing with an earlier release.
//! `tests/fixtures/biscuit6-dalek2/README.md` says how they were made. A
//! session expires after minutes, so the messages are checked one by one.

use entangle_pairing::{
    envelope::{make_code_commit, signing_payload},
    grant, PairingAccept, PairingCode, PairingFinalize, PairingRequest,
};
use entangle_signing::{IdentityKeyPair, Signature};
use entangle_types::peer_id::PeerId;

#[test]
fn older_pairing_messages_verify() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/biscuit6-dalek2/pairing.json"
    );
    let all: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let request: PairingRequest = serde_json::from_value(all["request"].clone()).unwrap();
    let accept: PairingAccept = serde_json::from_value(all["accept"].clone()).unwrap();
    let finalize: PairingFinalize = serde_json::from_value(all["finalize"].clone()).unwrap();
    let code = u32::try_from(all["code"].as_u64().unwrap()).unwrap();
    let code = PairingCode::from_u32(code).unwrap();

    let node = IdentityKeyPair::from_seed(&[0x11; 32]);
    let peer = IdentityKeyPair::from_seed(&[0x22; 32]);
    let id = |key: &IdentityKeyPair| PeerId::from_public_key_bytes(key.public().as_bytes());
    assert_eq!(request.initiator_peer_id, id(&node));
    assert_eq!(accept.responder_peer_id, id(&peer));
    assert_eq!(
        request.code_commit,
        make_code_commit(code, node.public().as_bytes())
    );

    // Each side signs the same bytes as before, and what it signed verifies.
    let payload = signing_payload(code, &request.nonce);
    for (key, hex) in [
        (&peer, &accept.signature_hex),
        (&node, &finalize.signature_hex),
    ] {
        let signature = Signature::from_hex(hex).unwrap();
        key.public().verify(&payload, &signature).unwrap();
        assert_eq!(key.sign(&payload), signature);
    }

    for (issuer, holder, token) in [
        (&peer, &node, accept.capability_token_hex.unwrap()),
        (&node, &peer, finalize.capability_token_hex.unwrap()),
    ] {
        grant::check(&token, issuer.public().as_bytes(), id(holder)).unwrap();
        assert!(grant::check(&token, holder.public().as_bytes(), id(holder)).is_err());
    }
}
