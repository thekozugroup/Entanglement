//! Runs the bridge verifier against the token files in
//! `testdata/bridge-vectors` (spec §6.4, "Test vectors").
//!
//! `expected.txt` there lists every file with the outcome: `accept`, or the
//! error code. The files are checked with the public key in `public-key.hex`
//! only, so they also cover the token format: a change that can no longer read
//! them fails here.
//!
//! To write the files again after a deliberate change of the format:
//! `UPDATE_BRIDGE_VECTORS=1 cargo test -p entangle-biscuits --test bridge_vectors`.
//! The keys are fixed, so an unchanged token gives an unchanged file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use biscuit_auth::{
    builder::{Algorithm, BiscuitBuilder, BlockBuilder},
    datalog::SymbolTable,
    KeyPair, PrivateKey,
};
use entangle_biscuits::{
    templates::root_public_key, verify_bridge_cap, BridgeError, BridgeVerifyContext, MESH_RELAY,
};
use entangle_types::peer_id::PeerId;

/// Signs the vectors. A test key: it was generated for these files, is public,
/// and must never be trusted by a node.
const TEST_KEY_BRIDGE_VECTORS: &str =
    "c1f3a3c0d7a24f3e8f0f2b8a5d5c9e4417b6b0a94c1d6e52f7083a9be4d21c6f";

/// The verifier's clock for the vectors: 2026-04-28T14:30:00Z.
const NOW: i64 = 1_777_386_600;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/bridge-vectors")
}

fn seeded(seed: [u8; 32]) -> KeyPair {
    KeyPair::from(&PrivateKey::from_bytes(&seed, Algorithm::Ed25519).unwrap())
}

fn endpoint_a() -> KeyPair {
    let mut seed = [0u8; 32];
    hex::decode_to_slice(TEST_KEY_BRIDGE_VECTORS, &mut seed).unwrap();
    seeded(seed)
}

fn bridge() -> PeerId {
    PeerId::from_public_key_bytes(&[0xAA; 32])
}

fn endpoint_b() -> PeerId {
    PeerId::from_public_key_bytes(&[0xBB; 32])
}

fn elsewhere() -> PeerId {
    PeerId::from_public_key_bytes(&[0xCC; 32])
}

/// A token of an authority block and one appended block, both given as
/// Datalog, so that a vector can hold what the library does not mint.
fn token(root: &KeyPair, authority: &str, block: &str) -> Vec<u8> {
    let authority = BiscuitBuilder::new().code(authority).unwrap();
    let block = BlockBuilder::new().code(block).unwrap();
    authority
        .build_with_key_pair(root, SymbolTable::new(), &seeded([1; 32]))
        .unwrap()
        .append_with_keypair(&seeded([2; 32]), block)
        .unwrap()
        .to_vec()
        .unwrap()
}

/// Every vector: file name, expected outcome, token.
fn vectors() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let grant = format!(
        "peer(\"{}\"); capability(\"{MESH_RELAY}\");",
        bridge().to_hex()
    );
    let dest = format!("dest_pin(\"{}\");", endpoint_b().to_hex());
    let rate = "rate_limit_bps(1048576);";
    let total = "total_bytes_cap(1073741824);";
    let expires = format!("expires({});", NOW + 1_800);
    let marker = "bridge(true);";
    let valid = format!("{dest}{rate}{total}{expires}{marker}");
    let with = |from: &str, to: &str| {
        assert!(valid.contains(from));
        token(&endpoint_a(), &grant, &valid.replace(from, to))
    };
    let and = |extra: &str| token(&endpoint_a(), &grant, &format!("{valid}{extra}"));
    vec![
        ("valid-bridge.bsk", "accept", with("", "")),
        (
            "valid-bridge-time-check.bsk",
            "accept",
            and("check if time($t), $t <= 2026-04-28T15:00:00Z;"),
        ),
        // The five of the specification.
        ("missing-rate-limit.bsk", "E0420", with(rate, "")),
        (
            "wrong-dest.bsk",
            "E0424",
            with(&endpoint_b().to_hex(), &elsewhere().to_hex()),
        ),
        (
            "expired-ttl.bsk",
            "E0412",
            with(&expires, &format!("expires({NOW});")),
        ),
        ("missing-total-bytes-cap.bsk", "E0420", with(total, "")),
        ("no-bridge-marker.bsk", "E0420", with(marker, "")),
        // The other mandatory facts and the ceilings.
        ("missing-dest.bsk", "E0420", with(&dest, "")),
        ("missing-ttl.bsk", "E0420", with(&expires, "")),
        (
            "ttl-too-long.bsk",
            "E0421",
            with(&expires, &format!("expires({});", NOW + 3_601)),
        ),
        (
            "rate-limit-too-high.bsk",
            "E0422",
            with("1048576", "1048577"),
        ),
        (
            "total-bytes-cap-too-high.bsk",
            "E0423",
            with("1073741824", "1073741825"),
        ),
        // Signer, holder and place of the facts.
        (
            "wrong-signer.bsk",
            "E0410",
            token(&seeded([3; 32]), &grant, &valid),
        ),
        (
            "wrong-bridge.bsk",
            "E0128",
            token(
                &endpoint_a(),
                &grant.replace(&bridge().to_hex(), &elsewhere().to_hex()),
                &valid,
            ),
        ),
        (
            "no-holder.bsk",
            "E0128",
            token(
                &endpoint_a(),
                &format!("capability(\"{MESH_RELAY}\");"),
                &valid,
            ),
        ),
        (
            "not-an-attenuation.bsk",
            "E0129",
            token(&endpoint_a(), &format!("{grant}{valid}"), &expires),
        ),
        (
            "wrong-capability.bsk",
            "E0412",
            token(
                &endpoint_a(),
                &grant.replace(MESH_RELAY, "mesh.peer"),
                &valid,
            ),
        ),
        // Content the verifier does not accept.
        ("unknown-fact.bsk", "E0130", and("priority(1);")),
        (
            "rule.bsk",
            "E0130",
            and("expires($t) <- rate_limit_bps($t);"),
        ),
        ("unknown-check.bsk", "E0130", and("reject if revoked($x);")),
        ("second-value.bsk", "E0131", and("rate_limit_bps(1);")),
        (
            "failing-check.bsk",
            "E0132",
            and("check if time($t), $t < 2026-04-28T14:30:00Z;"),
        ),
        (
            "malformed-rate-limit.bsk",
            "E0413",
            with("rate_limit_bps(1048576)", "rate_limit_bps(\"1048576\")"),
        ),
    ]
}

/// `accept`, or the code of the refusal.
fn outcome(token: &[u8], public_key: &[u8; 32]) -> String {
    let result = verify_bridge_cap(
        token,
        &root_public_key(public_key).unwrap(),
        &BridgeVerifyContext {
            now_unix_secs: NOW,
            bridge_peer_id: bridge(),
            expected_destination: endpoint_b(),
            require_capability: MESH_RELAY.into(),
        },
    );
    match result {
        Ok(_) => "accept".into(),
        Err(e) => code(&e),
    }
}

fn code(e: &BridgeError) -> String {
    let text = e.to_string();
    let (_, rest) = text
        .split_once("ENTANGLE-")
        .unwrap_or_else(|| panic!("no code in: {text}"));
    rest[..5].to_owned()
}

fn public_key_bytes(key: &KeyPair) -> [u8; 32] {
    key.public().to_bytes().try_into().unwrap()
}

/// The builder of the vectors gives what the list says. This runs the same
/// cases without the files, so the files and their source cannot drift apart
/// unnoticed.
#[test]
fn vectors_built_now_have_the_expected_outcome() {
    let key = public_key_bytes(&endpoint_a());
    let mut listed = String::from("# file: accept, or the ENTANGLE error code\n");
    let mut files = BTreeMap::new();
    for (file, expected, token) in vectors() {
        assert_eq!(outcome(&token, &key), expected, "{file}");
        listed.push_str(&format!("{file} {expected}\n"));
        assert!(
            files.insert(file, token).is_none(),
            "{file} is listed twice"
        );
    }
    if std::env::var_os("UPDATE_BRIDGE_VECTORS").is_some() {
        for (file, token) in files {
            std::fs::write(dir().join(file), token).unwrap();
        }
        let hex = format!("{}\n", hex::encode(key));
        std::fs::write(dir().join("public-key.hex"), hex).unwrap();
        std::fs::write(dir().join("expected.txt"), &listed).unwrap();
    }
    let committed = std::fs::read_to_string(dir().join("expected.txt")).unwrap();
    assert_eq!(
        committed.replace("\r\n", "\n"),
        listed,
        "expected.txt is out of date"
    );
}

/// Every committed file has the outcome `expected.txt` names, and the list and
/// the directory agree. Uses the public key file, not the test key.
#[test]
fn committed_vectors_have_the_expected_outcome() {
    let mut key = [0u8; 32];
    let hex = std::fs::read_to_string(dir().join("public-key.hex")).unwrap();
    hex::decode_to_slice(hex.trim(), &mut key).unwrap();

    let list = std::fs::read_to_string(dir().join("expected.txt")).unwrap();
    let expected: BTreeMap<&str, &str> = list
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_once(' ').expect("`<file> <outcome>`"))
        .collect();
    let on_disk: BTreeSet<String> = std::fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|f| f.ends_with(".bsk"))
        .collect();
    assert_eq!(
        on_disk,
        expected.keys().map(|f| f.to_string()).collect(),
        "expected.txt must list exactly the .bsk files"
    );
    for required in [
        "valid-bridge.bsk",
        "missing-rate-limit.bsk",
        "wrong-dest.bsk",
        "expired-ttl.bsk",
        "missing-total-bytes-cap.bsk",
        "no-bridge-marker.bsk",
    ] {
        assert!(on_disk.contains(required), "spec §6.4 names {required}");
    }
    for (file, expected) in expected {
        let token = std::fs::read(dir().join(file)).unwrap();
        assert_eq!(outcome(&token, &key), expected, "{file}");
    }
}
