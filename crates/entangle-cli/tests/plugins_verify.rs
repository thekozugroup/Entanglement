//! `entangle plugins verify` without `--rebuild`: the publisher signature.

use assert_cmd::Command;
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use predicates::prelude::*;
use std::path::Path;

/// A package directory whose plugin id names `publisher`, signed by `signer`.
fn package(dir: &Path, publisher: &IdentityKeyPair, signer: &IdentityKeyPair) {
    let wasm = b"\0asm";
    let manifest = format!(
        "[plugin]\nid = \"{}/hello@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n",
        publisher.fingerprint_hex()
    );
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), wasm).unwrap();
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&sign_artifact(wasm, manifest.as_bytes(), signer)).unwrap(),
    )
    .unwrap();
}

/// A trusted publisher cannot pass a package off as another trusted
/// publisher's, as at an install or a load.
#[test]
fn a_package_must_be_signed_by_the_publisher_it_names() {
    let home = tempfile::tempdir().unwrap();
    let (alice, bob) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let mut keyring = Keyring::new();
    for kp in [&alice, &bob] {
        keyring.add(TrustEntry {
            fingerprint: kp.fingerprint(),
            public_key: *kp.public().as_bytes(),
            publisher_name: "t".into(),
            added_at: 0,
            note: String::new(),
        });
    }
    keyring
        .save(&home.path().join(".entangle/keyring.toml"))
        .unwrap();
    let verify = |name: &str, signer: &IdentityKeyPair| {
        let dir = home.path().join(name);
        package(&dir, &alice, signer);
        Command::cargo_bin("entangle")
            .unwrap()
            .env("HOME", home.path())
            .args(["plugins", "verify"])
            .arg(dir)
            .assert()
    };

    let id = format!("{}/hello@0.1.0", alice.fingerprint_hex());
    verify("good", &alice)
        .success()
        .stdout(predicate::str::contains("PASS").and(predicate::str::contains(id)));
    verify("forged", &bob)
        .failure()
        .stdout(predicate::str::contains("PASS").not())
        .stderr(predicate::str::contains("FAIL").and(predicate::str::contains("ENTANGLE-E0105")));
    let stranger = IdentityKeyPair::generate();
    verify("unknown", &stranger)
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0101"));
}
