use entangle_oci::PackageFiles;
use entangle_signing::Keyring;
use std::{fs, path::Path};

fn main() {
    let dir = Path::new("docs/testing/production-review/evidence/candidate-42bb9a33/package-operator/published-fixture");
    let keyring = Keyring::load(&dir.join("test-publisher-keyring.toml")).unwrap();
    let archive = fs::read(dir.join("hello-world-0.1.0.tar.zst")).unwrap();
    let signature = fs::read(dir.join("hello-world-0.1.0.tar.zst.sig")).unwrap();
    let package = PackageFiles::from_signed_archive(&archive, &signature, &keyring).unwrap();
    assert_eq!(package.plugin_id.to_string(), "b7f8ba591af7a3edef4f428b7dd0a75c/hello-world@0.1.0");
    println!("Verified {}", package.plugin_id);
}
