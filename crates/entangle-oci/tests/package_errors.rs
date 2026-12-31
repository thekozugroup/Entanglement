//! Errors about a package that is not trusted yet: they show text from the
//! package in quotes, on one line, and name the place in the file.

use entangle_oci::{sign_archive, verify_archive_signature, verify_files, PackageFiles};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};

const ID: &str = "00112233445566778899aabbccddeeff/tool@1.0.0";

fn assert_quoted(text: &str, expected: &str) {
    assert!(text.contains(expected), "{text}");
    assert_eq!(text.lines().count(), 1, "{text}");
}

fn signed_text(key: &IdentityKeyPair) -> String {
    String::from_utf8(sign_archive(b"archive", ID, key).unwrap()).unwrap()
}

#[test]
fn a_detached_signature_is_quoted() {
    let good = signed_text(&IdentityKeyPair::generate());
    let refusal = |text: &str| {
        let e = verify_archive_signature(b"archive", text.as_bytes(), &Keyring::new());
        e.unwrap_err().to_string()
    };

    let mut doc: toml::Table = toml::from_str(&good).unwrap();
    doc.insert("archive_sha256".into(), "00\nPASS".into());
    let text = refusal(&toml::to_string(&doc).unwrap());
    assert!(text.starts_with("ENTANGLE-E0823"), "{text}");
    assert_quoted(&text, r#"with sha256 "00\nPASS","#);

    let line = good.lines().count() + 1;
    let text = refusal(&format!("{good}\"x\\nPASS\" = 1\n"));
    assert!(text.starts_with("ENTANGLE-E0823"), "{text}");
    assert_quoted(&text, &format!("line {line}, column 1: \""));
    assert_quoted(&text, r"x\nPASS");
}

#[test]
fn the_files_of_a_package_are_quoted() {
    let key = IdentityKeyPair::generate();
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: key.fingerprint(),
        public_key: *key.public().as_bytes(),
        publisher_name: "t".into(),
        added_at: 0,
        note: String::new(),
    });
    let refusal = |manifest: &str, signature: Option<&str>| {
        let bundle = sign_artifact(b"wasm", manifest.as_bytes(), &key);
        let signature = signature.map_or_else(|| toml::to_string(&bundle).unwrap(), str::to_owned);
        let files = PackageFiles {
            manifest: manifest.into(),
            wasm: b"wasm".to_vec(),
            signature: signature.into(),
            ..PackageFiles::default()
        };
        verify_files(files, &keyring).unwrap_err().to_string()
    };

    let twice = "\n\"x\\nPASS\" = 1\n  \"x\\nPASS\" = 1\n";
    let text = refusal("", Some(twice));
    assert_quoted(&text, "signature bundle TOML: line 3, column 3: \"");
    assert_quoted(&text, r"x\nPASS");
    let text = refusal(twice, None);
    assert_quoted(&text, "entangle.toml: line 3, column 3: \"");
    assert_quoted(&text, r"x\nPASS");

    let text = refusal(
        &format!(
            "[plugin]\nid = \"{}/tool@1.0.0\"\n[signature]\npublisher = \"x\\nPASS\"\n",
            key.fingerprint_hex()
        ),
        None,
    );
    assert_quoted(&text, r#"ENTANGLE-E0105"#);
    assert_quoted(&text, r#"names publisher "x\nPASS""#);
}
