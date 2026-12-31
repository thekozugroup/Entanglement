//! Tokens that an earlier release minted and stored still verify, still take
//! an attenuation, and keep the revocation ids that the release recorded.
//! `tests/fixtures/biscuit6-dalek2/README.md` says how they were made.

use entangle_biscuits::templates::{
    self, root_public_key, Operation, RequestCheck, RequestVerifier, StaticRevocations, TokenError,
};
use entangle_biscuits::{
    attenuate_biscuit, make_bridge_attenuation, parse, verify, verify_bridge_cap,
    BridgeVerifyContext, ClaimSet, VerifyContext, MESH_RELAY,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

struct Older(serde_json::Value);

impl Older {
    fn load() -> Self {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/biscuit6-dalek2/tokens.json"
        );
        Self(serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap())
    }

    fn now(&self) -> i64 {
        self.0["now"].as_i64().unwrap()
    }

    fn token(&self, name: &str) -> Vec<u8> {
        hex::decode(self.0[name]["token"].as_str().unwrap()).unwrap()
    }

    fn revocation_ids(&self, name: &str) -> Vec<Vec<u8>> {
        let ids = self.0[name]["revocation_ids"].as_array().unwrap();
        ids.iter()
            .map(|id| hex::decode(id.as_str().unwrap()).unwrap())
            .collect()
    }
}

/// The node that minted every token.
fn issuer() -> [u8; 32] {
    *IdentityKeyPair::from_seed(&[0x11; 32]).public().as_bytes()
}

fn holder() -> PeerId {
    let key = IdentityKeyPair::from_seed(&[0x22; 32]);
    PeerId::from_public_key_bytes(key.public().as_bytes())
}

#[test]
fn the_revocation_ids_of_every_token_are_the_stored_ones() {
    let older = Older::load();
    let root = root_public_key(&issuer()).unwrap();
    for (name, blocks) in [
        ("mesh_peer", 1),
        ("mesh_peer_expiring", 1),
        ("gpu_job", 2),
        ("agent_session", 2),
        ("request", 2),
        ("grant", 1),
        ("bridge", 2),
    ] {
        let token = parse(&older.token(name), &root).unwrap();
        let ids = token.revocation_identifiers();
        assert_eq!(ids.len(), blocks, "{name}");
        assert_eq!(ids, older.revocation_ids(name), "{name}");
        assert_eq!(token.to_vec().unwrap(), older.token(name), "{name}");
    }
}

#[test]
fn an_older_mesh_peer_token_verifies_and_is_presented() {
    let older = Older::load();
    let token = older.token("mesh_peer");
    let now = older.now();
    let grant = templates::verify_mesh_peer_grant(&token, &issuer(), holder(), now).unwrap();
    assert_eq!(grant.revocation_ids, older.revocation_ids("mesh_peer"));
    assert_eq!(grant.expires, None);
    let other = PeerId::from_public_key_bytes(&issuer());
    assert!(matches!(
        templates::verify_mesh_peer_grant(&token, &issuer(), other, now),
        Err(TokenError::WrongHolder { .. })
    ));

    let expiring = older.token("mesh_peer_expiring");
    templates::verify_mesh_peer_grant(&expiring, &issuer(), holder(), now + 59).unwrap();
    assert!(matches!(
        templates::verify_mesh_peer_grant(&expiring, &issuer(), holder(), now + 60),
        Err(TokenError::Expired { .. })
    ));

    // This release attenuates the older token; the revocation of the older
    // one still covers the result.
    let presented = templates::present_for_request(&token, &issuer(), [7; 32], now).unwrap();
    let verifier = RequestVerifier::new(&issuer()).unwrap();
    let task = Operation::Task {
        requests_gpu: false,
    };
    let ask = |v: &RequestVerifier| v.verify_at(&presented, holder(), [7; 32], task, now);
    ask(&verifier).unwrap();
    let revoked = StaticRevocations::new();
    revoked.revoke(older.revocation_ids("mesh_peer"));
    let verifier = RequestVerifier::new(&issuer())
        .unwrap()
        .with_revocations(std::sync::Arc::new(revoked));
    assert_eq!(ask(&verifier).unwrap_err(), TokenError::Revoked);
}

#[test]
fn older_template_tokens_keep_their_restrictions() {
    let older = Older::load();
    let root = root_public_key(&issuer()).unwrap();
    let now = older.now();

    let gpu = older.token("gpu_job");
    templates::verify_gpu_job(&gpu, &root, holder(), now, true).unwrap();
    assert!(templates::verify_gpu_job(&gpu, &root, holder(), now, false).is_err());

    let session = older.token("agent_session");
    templates::verify_agent_session(&session, &root, holder(), "session-1", now).unwrap();
    assert!(templates::verify_agent_session(&session, &root, holder(), "session-2", now).is_err());

    let check = |binding| RequestCheck {
        root: &root,
        presenter: holder(),
        binding,
        operation: Operation::Stream {
            requests_gpu: false,
        },
        now_unix_secs: now,
        received_frame_len: 0,
    };
    let request = older.token("request");
    let verified = templates::verify_request(&request, &check([0xb1; 32])).unwrap();
    assert_eq!(verified.nonce, [0x5a; 16]);
    assert_eq!(verified.expires, now + 60);
    assert!(matches!(
        templates::verify_request(&request, &check([0xb2; 32])),
        Err(TokenError::BindingMismatch(_))
    ));
}

#[test]
fn an_older_grant_and_bridge_cap_verify() {
    let older = Older::load();
    let root = root_public_key(&issuer()).unwrap();
    let now = older.now();
    let ctx = VerifyContext {
        now_unix_secs: now,
        local_peer_id: holder(),
    };
    let grant = parse(&older.token("grant"), &root).unwrap();
    let facts = verify(&grant, &ctx, MESH_RELAY).unwrap();
    assert_eq!(
        facts.authority_capabilities,
        [MESH_RELAY, "storage.\"quoted\"\n"]
    );

    let destination = PeerId::from_public_key_bytes(&[0xDD; 32]);
    let ctx = BridgeVerifyContext {
        now_unix_secs: now,
        bridge_peer_id: holder(),
        expected_destination: destination,
        require_capability: MESH_RELAY.into(),
    };
    let cap = older.token("bridge");
    let facts = verify_bridge_cap(&cap, &root, &ctx).unwrap();
    assert_eq!(
        (facts.rate_limit_bps, facts.total_bytes_cap),
        (1_000, 10_000)
    );
    assert_eq!(facts.cap_id, older.revocation_ids("bridge")[1]);

    // An appended block narrows it and keeps its byte count.
    let shorter = ClaimSet::new().expires(now + 30);
    let narrowed = attenuate_biscuit(&cap, &root, &shorter).unwrap();
    let narrowed = verify_bridge_cap(&narrowed, &root, &ctx).unwrap();
    assert_eq!(narrowed.cap_id, facts.cap_id);
    assert_eq!(narrowed.expires, now + 30);

    // This release makes a bridge cap of the older grant.
    let bridge = make_bridge_attenuation(destination, 1, 2, now + 60);
    let cap = attenuate_biscuit(&older.token("grant"), &root, &bridge).unwrap();
    verify_bridge_cap(&cap, &root, &ctx).unwrap();
}
