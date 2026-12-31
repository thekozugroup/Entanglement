//! Keys, signatures, package bundles, keyrings and share sets that an earlier
//! release wrote are still read, and Ed25519 accepts exactly what it accepted
//! then. `tests/fixtures/biscuit6-dalek2/README.md` says how they were made.

use std::path::PathBuf;

use entangle_signing::{
    shamir, sign_artifact_at, verify_artifact, IdentityKeyPair, IdentityPublicKey, Keyring,
    RevocationSet, Signature, SignatureBundle,
};

fn fixture(name: &str) -> PathBuf {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/biscuit6-dalek2"
    );
    PathBuf::from(dir).join(name)
}

fn text(name: &str) -> String {
    std::fs::read_to_string(fixture(name)).unwrap()
}

/// The key file is read, written again byte for byte, and makes the same
/// signatures: Ed25519 has no random part, so a difference is a change of the
/// format.
#[test]
fn an_older_identity_key_signs_as_before() {
    let keys: serde_json::Value = serde_json::from_str(&text("keys.json")).unwrap();
    let keys = keys.as_object().unwrap();
    assert_eq!(keys.len(), 3);
    for (name, key) in keys {
        let of = |field: &str| key[field].as_str().unwrap().to_owned();
        let pair = IdentityKeyPair::from_pem(&of("pem")).unwrap();
        assert_eq!(pair.to_pem(), of("pem"), "{name}");
        assert_eq!(hex::encode(pair.public().as_bytes()), of("public_key"));
        assert_eq!(pair.fingerprint_hex(), of("fingerprint"));
        let signatures = key["signatures"].as_array().unwrap();
        assert_eq!(signatures.len(), 3);
        for entry in signatures {
            let message = hex::decode(entry["message"].as_str().unwrap()).unwrap();
            let signature = Signature::from_hex(entry["signature"].as_str().unwrap()).unwrap();
            pair.public().verify_strict(&message, &signature).unwrap();
            assert_eq!(pair.sign(&message), signature, "{name}");
        }
    }
}

/// A key file whose public half belongs to another key is refused.
#[test]
fn a_key_file_with_another_public_key_is_refused() {
    use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey as _, KeypairBytes};
    let file = |secret: u8, public: u8| {
        let public = IdentityKeyPair::from_seed(&[public; 32]).public();
        KeypairBytes {
            secret_key: [secret; 32],
            public_key: Some(ed25519_dalek::pkcs8::PublicKeyBytes(*public.as_bytes())),
        }
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap()
    };
    IdentityKeyPair::from_pem(&file(1, 1)).expect("control: the halves match");
    assert!(IdentityKeyPair::from_pem(&file(1, 2)).is_err());
}

#[test]
fn an_older_package_verifies_against_an_older_keyring() {
    let keyring = Keyring::load(&fixture("state/keyring.toml"), &RevocationSet::new()).unwrap();
    let artifact = std::fs::read(fixture("package/artifact.bin")).unwrap();
    let manifest = std::fs::read(fixture("package/manifest.txt")).unwrap();
    let bundle: SignatureBundle = toml::from_str(&text("package/artifact.bin.sig")).unwrap();
    let signer = verify_artifact(&artifact, &manifest, &bundle, &keyring).unwrap();
    assert_eq!(signer.publisher_name, "publisher");
    assert!(verify_artifact(b"other", &manifest, &bundle, &keyring).is_err());
    assert!(verify_artifact(&artifact, b"other", &bundle, &keyring).is_err());

    let publisher = IdentityKeyPair::from_seed(&[0x33; 32]);
    let again = sign_artifact_at(&artifact, &manifest, &publisher, bundle.created_at);
    assert_eq!(
        toml::to_string(&again).unwrap(),
        text("package/artifact.bin.sig")
    );
}

#[test]
fn older_shares_combine() {
    let shares: Vec<_> = text("shares.txt")
        .lines()
        .map(|line| shamir::Share::decode(line).unwrap())
        .collect();
    assert_eq!(shares.len(), 3);
    for pair in [[0, 1], [0, 2], [1, 2]] {
        let two = pair.map(|i| shares[i].clone());
        assert_eq!(shamir::combine(&two).unwrap(), [0x11; 32]);
    }
    assert!(shamir::combine(&shares[..1]).is_err());
}

/// Public keys and signatures at the edges of the rules (points of small and
/// of mixed order, encodings that are not canonical, a scalar that is not
/// reduced) get the same answer as before.
#[test]
fn the_rules_for_ed25519_signatures_have_not_moved() {
    let mut seen = std::collections::BTreeMap::new();
    for line in text("ed25519-verdicts.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        let [key, message, signature, expected] = fields[..] else {
            panic!("{line}");
        };
        let key: [u8; 32] = hex::decode(key).unwrap().try_into().unwrap();
        let message = hex::decode(message).unwrap();
        let signature = Signature::from_hex(signature).unwrap();
        let answers = IdentityPublicKey::from_bytes(&key).map_or("-".to_owned(), |key| {
            let mut answers = "k".to_owned();
            if key.verify(&message, &signature).is_ok() {
                answers.push('v');
            }
            if key.verify_strict(&message, &signature).is_ok() {
                answers.push('s');
            }
            answers
        });
        assert_eq!(answers, expected, "{line}");
        *seen.entry(answers).or_insert(0) += 1;
    }
    // Every kind of answer occurs, so the file does test the borders.
    for answers in ["-", "k", "kv", "kvs"] {
        assert!(seen.contains_key(answers), "{answers}: {seen:?}");
    }
}
