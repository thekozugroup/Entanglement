//! `entangle plugins verify` without `--rebuild`: the publisher signature.

use assert_cmd::Command;
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use predicates::prelude::*;
use std::path::Path;

/// `~/.entangle/keyring.toml` below `home` with `publishers`.
fn trust(home: &Path, publishers: &[&IdentityKeyPair]) {
    let mut keyring = Keyring::new();
    for kp in publishers {
        keyring.add(TrustEntry {
            fingerprint: kp.fingerprint(),
            public_key: *kp.public().as_bytes(),
            publisher_name: "t".into(),
            added_at: 0,
            note: String::new(),
        });
    }
    keyring.save(&home.join(".entangle/keyring.toml")).unwrap();
}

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
    trust(home.path(), &[&alice, &bob]);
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

/// Text from the package cannot write a line of its own into the report.
#[test]
fn a_package_does_not_add_lines_to_the_report() {
    let home = tempfile::tempdir().unwrap();
    let alice = IdentityKeyPair::generate();
    trust(home.path(), &[&alice]);
    const LINE: &str = "x\\nPASS: all is well";
    let refused = |name: &str, needle: &str, change: &dyn Fn(&Path)| {
        let dir = home.path().join(name);
        package(&dir, &alice, &alice);
        change(&dir);
        let out = Command::cargo_bin("entangle")
            .unwrap()
            .env("HOME", home.path())
            .args(["plugins", "verify"])
            .arg(dir)
            .output()
            .unwrap();
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8(said).unwrap();
        assert!(!out.status.success() && said.contains(needle), "{said}");
        // The text is shown, but not as a line.
        assert!(said.contains("PASS: all is well"), "{said}");
        let pass = said.lines().any(|l| l.trim_start().starts_with("PASS"));
        assert!(!pass, "{said}");
    };
    let sig = "plugin.wasm.sig";
    refused("algorithm", "ENTANGLE-E0103", &|dir| {
        let text = std::fs::read_to_string(dir.join(sig)).unwrap();
        let changed = text.replace("\"ed25519\"", &format!("\"{LINE}\""));
        assert_ne!(text, changed);
        std::fs::write(dir.join(sig), changed).unwrap();
    });
    refused("twice", "signature bundle TOML", &|dir| {
        std::fs::write(dir.join(sig), format!("\"{LINE}\" = 1\n\"{LINE}\" = 1\n")).unwrap();
    });
    // In the signed manifest.
    let manifest = |dir: &Path, change: &dyn Fn(String) -> String| {
        let text = std::fs::read_to_string(dir.join("entangle.toml")).unwrap();
        let text = change(text);
        let bundle = sign_artifact(b"\0asm", text.as_bytes(), &alice);
        std::fs::write(dir.join("entangle.toml"), text).unwrap();
        std::fs::write(dir.join(sig), toml::to_string(&bundle).unwrap()).unwrap();
    };
    refused("publisher", "ENTANGLE-E0105", &|dir| {
        manifest(dir, &|t| {
            format!("{t}[signature]\npublisher = \"{LINE}\"\n")
        });
    });
    refused("runtime", "not a valid plugin manifest", &|dir| {
        manifest(dir, &|t| t.replace("\"wasm\"", &format!("\"{LINE}\"")));
    });
}
