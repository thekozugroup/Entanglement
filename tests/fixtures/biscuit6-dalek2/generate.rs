//! Writes the files of this directory. README.md says how it was run.
//!
//! It is not part of the workspace: it needs ed25519-dalek 2, curve25519-dalek 4
//! and biscuit-auth 6.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use curve25519_dalek::{
    constants::{ED25519_BASEPOINT_POINT as B, EIGHT_TORSION},
    edwards::CompressedEdwardsY,
    scalar::Scalar,
};
use entangle_biscuits::templates::{self, RequestRestrictions};
use entangle_biscuits::{attenuate_biscuit, make_bridge_attenuation, mint, ClaimSet, MESH_RELAY};
use entangle_pairing::{envelope, PairingAccept, PairingCode, PairingFinalize, PairingRequest};
use entangle_peers::{PeerStore, RevocationStore, TrustedPeer};
use entangle_signing::{
    artifact::sign_artifact_at, shamir, IdentityKeyPair, IdentityPublicKey, Keyring, Signature,
    TrustEntry,
};
use entangle_types::peer_id::PeerId;
use serde_json::json;
use sha2::{Digest as _, Sha512};

const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

fn id(key: &IdentityKeyPair) -> PeerId {
    PeerId::from_public_key_bytes(key.public().as_bytes())
}

fn hexes(ids: &[Vec<u8>]) -> Vec<String> {
    ids.iter().map(hex::encode).collect()
}

fn write_json(path: PathBuf, value: &serde_json::Value) {
    let text = serde_json::to_string_pretty(value).unwrap();
    std::fs::write(path, text + "\n").unwrap();
}

/// `cargo run --example generate -- <output directory> <entangle binary>`
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = PathBuf::from(&args[1]);
    std::fs::create_dir_all(&out).unwrap();
    // `node` owns the state files, `peer` is paired with it, `publisher`
    // signs packages.
    let node = IdentityKeyPair::from_seed(&[0x11; 32]);
    let peer = IdentityKeyPair::from_seed(&[0x22; 32]);
    let publisher = IdentityKeyPair::from_seed(&[0x33; 32]);

    keys(
        &out,
        &[("node", &node), ("peer", &peer), ("publisher", &publisher)],
    );
    tokens(&out, &node, &peer);
    pairing(&out, &node, &peer);
    state(&out, &node, &peer, &publisher, Path::new(&args[2]));
    package(&out, &publisher);
    let shares: Vec<String> = shamir::split(&[0x11; 32], 2, 3)
        .unwrap()
        .iter()
        .map(shamir::Share::encode)
        .collect();
    std::fs::write(out.join("shares.txt"), shares.join("\n") + "\n").unwrap();
    verdicts(&out);
}

fn keys(out: &Path, keys: &[(&str, &IdentityKeyPair)]) {
    let mut all = BTreeMap::new();
    for (name, key) in keys {
        let signatures: Vec<_> = [&b""[..], b"entangle", &[0xff; 300]]
            .iter()
            .map(|m| json!({"message": hex::encode(m), "signature": key.sign(m).to_hex()}))
            .collect();
        all.insert(
            name.to_string(),
            json!({
                "pem": key.to_pem(),
                "public_key": hex::encode(key.public().as_bytes()),
                "fingerprint": key.fingerprint_hex(),
                "signatures": signatures,
            }),
        );
    }
    write_json(out.join("keys.json"), &json!(all));
}

/// Tokens that `node` issued to `peer`.
fn tokens(out: &Path, node: &IdentityKeyPair, peer: &IdentityKeyPair) {
    let issuer = *node.public().as_bytes();
    let root = templates::root_keypair(node).unwrap();
    let ids = |token: &[u8]| {
        let b = biscuit_auth::Biscuit::from(token, root.public()).unwrap();
        hexes(&b.revocation_identifiers())
    };
    let entry = |token: &[u8]| json!({"token": hex::encode(token), "revocation_ids": ids(token)});

    let mesh_peer = templates::mint_mesh_peer(node, id(peer), None).unwrap();
    assert_eq!(hexes(&mesh_peer.revocation_ids), ids(&mesh_peer.bytes));
    let base = &mesh_peer.bytes;
    let expiring = templates::mint_mesh_peer(node, id(peer), Some(NOW + 60)).unwrap();
    let gpu = templates::attenuate_gpu_job(base, &issuer, Some(NOW + 600)).unwrap();
    let session =
        templates::attenuate_agent_session(base, &issuer, "session-1", NOW + 600, NOW).unwrap();
    let request = templates::attenuate_for_request(
        base,
        &issuer,
        &RequestRestrictions {
            expires: NOW + 60,
            nonce: [0x5a; 16],
            binding: [0xb1; 32],
        },
    )
    .unwrap();
    let claims = ClaimSet::new()
        .issued_to(id(peer))
        .capability(MESH_RELAY)
        .capability("storage.\"quoted\"\n");
    let grant = mint(&root, &claims).unwrap();
    let bridge = attenuate_biscuit(
        &grant,
        &root.public(),
        &make_bridge_attenuation(
            PeerId::from_public_key_bytes(&[0xDD; 32]),
            1_000,
            10_000,
            NOW + 600,
        ),
    )
    .unwrap();
    write_json(
        out.join("tokens.json"),
        &json!({
            "now": NOW,
            "mesh_peer": entry(base),
            "mesh_peer_expiring": entry(&expiring.bytes),
            "gpu_job": entry(&gpu),
            "agent_session": entry(&session),
            "request": entry(&request),
            "grant": entry(&grant),
            "bridge": entry(&bridge),
        }),
    );
}

/// The three messages of a pairing that `node` starts and `peer` accepts.
fn pairing(out: &Path, node: &IdentityKeyPair, peer: &IdentityKeyPair) {
    let code = PairingCode::from_u32(246_810).unwrap();
    let nonce = [0x77; 32];
    let payload = envelope::signing_payload(code, &nonce);
    let grant = |from: &IdentityKeyPair, to: &IdentityKeyPair| {
        Some(entangle_pairing::grant::to_hex(
            &entangle_pairing::grant::issue(from, id(to)).unwrap(),
        ))
    };
    let request = PairingRequest {
        initiator_peer_id: id(node),
        initiator_pubkey_hex: hex::encode(node.public().as_bytes()),
        initiator_display_name: "node".into(),
        code_commit: envelope::make_code_commit(code, node.public().as_bytes()),
        nonce,
        created_at_secs: NOW as u64,
    };
    let accept = PairingAccept {
        responder_peer_id: id(peer),
        responder_pubkey_hex: hex::encode(peer.public().as_bytes()),
        responder_display_name: "peer".into(),
        signature_hex: peer.sign(&payload).to_hex(),
        created_at_secs: NOW as u64,
        capability_token_hex: grant(peer, node),
    };
    let finalize = PairingFinalize {
        signature_hex: node.sign(&payload).to_hex(),
        created_at_secs: NOW as u64,
        capability_token_hex: grant(node, peer),
    };
    write_json(
        out.join("pairing.json"),
        &json!({"code": code.as_u32(), "request": request, "accept": accept, "finalize": finalize}),
    );
}

/// The files in `~/.entangle` of `node` after it paired twice with `peer`,
/// and a backup of them.
fn state(
    out: &Path,
    node: &IdentityKeyPair,
    peer: &IdentityKeyPair,
    publisher: &IdentityKeyPair,
    entangle: &Path,
) {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".entangle");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("identity.key"), node.to_pem()).unwrap();

    let peers = PeerStore::open(dir.join("peers.toml")).unwrap();
    let revoked = RevocationStore::open(dir.join("revoked-tokens.toml")).unwrap();
    let mut issued = Vec::new();
    for _ in 0..2 {
        let to_peer = templates::mint_mesh_peer(node, id(peer), None).unwrap();
        let from_peer = templates::mint_mesh_peer(peer, id(node), None).unwrap();
        let record = TrustedPeer::new(
            id(peer),
            hex::encode(peer.public().as_bytes()),
            "peer".into(),
        )
        .with_tokens(Some(&from_peer.bytes), &to_peer.revocation_ids);
        peers.add_paired(record, &revoked).unwrap();
        issued.push(hex::encode(&to_peer.bytes));
    }
    Keyring::edit(&dir.join("keyring.toml"), |k| {
        k.add(TrustEntry {
            fingerprint: publisher.fingerprint(),
            public_key: *publisher.public().as_bytes(),
            publisher_name: "publisher".into(),
            added_at: NOW as u64,
            note: "test".into(),
        });
        Ok::<_, entangle_signing::KeyringError>(())
    })
    .unwrap();

    let archive = out.join("node.backup");
    let _ = std::fs::remove_file(&archive);
    let status = Command::new(entangle)
        .env("HOME", home.path())
        .env("ENTANGLE_BACKUP_PASSPHRASE", "correct horse battery")
        .args(["backup", "--to"])
        .arg(&archive)
        .status()
        .unwrap();
    assert!(status.success());

    let to = out.join("state");
    std::fs::create_dir_all(&to).unwrap();
    for file in ["keyring.toml", "peers.toml", "revoked-tokens.toml"] {
        std::fs::copy(dir.join(file), to.join(file)).unwrap();
    }
    // The two tokens `node` issued: the first is revoked, the second is not.
    write_json(to.join("issued-tokens.json"), &json!(issued));
}

fn package(out: &Path, publisher: &IdentityKeyPair) {
    let dir = out.join("package");
    std::fs::create_dir_all(&dir).unwrap();
    let plugin_id = format!("{}/old-crypto@1.0.0", publisher.fingerprint_hex());
    let artifact = b"the bytes of an artifact\n";
    let manifest = format!("# the bytes of a manifest\nid = \"{plugin_id}\"\n");
    std::fs::write(dir.join("artifact.bin"), artifact).unwrap();
    std::fs::write(dir.join("manifest.txt"), &manifest).unwrap();
    let bundle = sign_artifact_at(artifact, manifest.as_bytes(), publisher, NOW as u64);
    std::fs::write(
        dir.join("artifact.bin.sig"),
        toml::to_string(&bundle).unwrap(),
    )
    .unwrap();
    let archive = entangle_oci::detached::sign_archive(artifact, &plugin_id, publisher).unwrap();
    std::fs::write(dir.join("archive.sig"), archive).unwrap();
    let listing = entangle_oci::MirrorListing {
        version: 1,
        repository: "entangle/old-crypto".into(),
        tags: BTreeMap::new(),
        generated_at: NOW as u64,
        expires_at: NOW as u64 + 3_600,
    };
    let (listing, signature) = entangle_oci::sign_listing(&listing, publisher).unwrap();
    std::fs::write(dir.join("listing.json"), listing).unwrap();
    std::fs::write(dir.join("listing.json.sig"), signature).unwrap();
}

/// Public keys and signatures at the edges of the rules, with the answer of
/// `IdentityPublicKey::from_bytes`, `verify` and `verify_strict` for each.
fn verdicts(out: &Path) {
    // Every encoding of a point of small order that decompresses: the eight
    // canonical ones, `y` not reduced, and `x = 0` with the sign bit set.
    let mut small: Vec<[u8; 32]> = EIGHT_TORSION.iter().map(|p| p.compress().0).collect();
    for (low, high) in [
        (0x01, 0x80), // y = 1, sign
        (0xec, 0xff), // y = -1, sign
        (0xed, 0x7f), // y = p
        (0xed, 0xff),
        (0xee, 0x7f), // y = p + 1
        (0xee, 0xff),
    ] {
        let mut y = [if low == 1 { 0 } else { 0xff }; 32];
        (y[0], y[31]) = (low, high);
        assert!(CompressedEdwardsY(y).decompress().unwrap().is_small_order());
        small.push(y);
    }
    assert_eq!(small.len(), 14);

    let order_plus = |s: Scalar, times: u16| {
        let l: [u8; 32] = (Scalar::ZERO - Scalar::ONE).to_bytes(); // l - 1
        let mut bytes = s.to_bytes();
        for _ in 0..times {
            let mut carry = 1u16; // l = (l - 1) + 1
            for (b, add) in bytes.iter_mut().zip(l) {
                carry += u16::from(*b) + u16::from(add);
                *b = carry.to_le_bytes()[0];
                carry >>= 8;
            }
            assert_eq!(carry, 0);
        }
        bytes
    };
    let k = |r: &[u8; 32], a: &[u8; 32], m: &[u8]| {
        let hash: [u8; 64] = Sha512::new()
            .chain_update(r)
            .chain_update(a)
            .chain_update(m)
            .finalize()
            .into();
        Scalar::from_bytes_mod_order_wide(&hash)
    };

    let mut cases: Vec<([u8; 32], Vec<u8>, [u8; 32], [u8; 32])> = Vec::new();
    let secret = Scalar::from_bytes_mod_order([0x42; 32]);
    let nonce = Scalar::from_bytes_mod_order([0x24; 32]);
    // Key and R of small order, s = 0. Different messages, because whether
    // the equation holds depends on the hash.
    for (i, a) in small.iter().enumerate() {
        for (j, r) in small.iter().enumerate() {
            cases.push((*a, vec![i as u8, j as u8], *r, [0; 32]));
        }
    }
    // A key of small order under an ordinary R, and the reverse.
    for (i, point) in small.iter().enumerate() {
        let r = (B * nonce).compress().0;
        cases.push((*point, vec![0xa0, i as u8], r, nonce.to_bytes()));
        let a = (B * secret).compress().0;
        let s = k(point, &a, b"R") * secret;
        cases.push((a, b"R".to_vec(), *point, s.to_bytes()));
    }
    // Keys and R of mixed order, and s that is not reduced.
    for i in 0..8 {
        for j in 0..8 {
            let a = (B * secret + EIGHT_TORSION[i]).compress().0;
            let r = (B * nonce + EIGHT_TORSION[j]).compress().0;
            let m = vec![0xb0, i as u8, j as u8];
            let s = nonce + k(&r, &a, &m) * secret;
            cases.push((a, m, r, s.to_bytes()));
        }
    }
    let a = (B * secret).compress().0;
    let r = (B * nonce).compress().0;
    let s = nonce + k(&r, &a, b"s") * secret;
    for times in 0..8 {
        cases.push((a, b"s".to_vec(), r, order_plus(s, times)));
    }
    let mut high = s.to_bytes();
    for bit in [0x20, 0x40, 0x80] {
        high[31] = s.to_bytes()[31] | bit;
        cases.push((a, b"s".to_vec(), r, high));
    }
    // Encodings that are not a point: y = 2, y = p + 2.
    for low in [2, 0xef] {
        let mut y = [if low == 2 { 0 } else { 0xff }; 32];
        (y[0], y[31]) = (low, if low == 2 { 0 } else { 0x7f });
        cases.push((y, b"y".to_vec(), r, s.to_bytes()));
        cases.push((a, b"y".to_vec(), y, s.to_bytes()));
    }

    let mut text = String::from(
        "# public key, message, signature, answers: k the key is accepted, v verify accepts, \
         s verify_strict accepts\n",
    );
    for (a, m, r, s) in cases {
        let mut signature = Signature([0; 64]);
        signature.0[..32].copy_from_slice(&r);
        signature.0[32..].copy_from_slice(&s);
        let answers = match IdentityPublicKey::from_bytes(&a) {
            Err(_) => "-".to_owned(),
            Ok(key) => {
                let v = key.verify(&m, &signature).is_ok();
                let strict = key.verify_strict(&m, &signature).is_ok();
                format!(
                    "k{}{}",
                    if v { "v" } else { "" },
                    if strict { "s" } else { "" }
                )
            }
        };
        text += &format!(
            "{} {} {} {answers}\n",
            hex::encode(a),
            hex::encode(&m),
            signature.to_hex()
        );
    }
    std::fs::write(out.join("ed25519-verdicts.txt"), text).unwrap();
}
