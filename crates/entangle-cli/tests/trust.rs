//! Revoked publisher keys through the CLI: every path that takes a key
//! refuses a revoked one, whatever file or argument the key comes from.
//!
//! The CLI runs as a child process with `$HOME` in a temp dir. Servers are
//! in-process and on loopback.

use assert_cmd::Command;
use entangle_oci::testing::{MockOptions, MockRegistry, TestCa};
use entangle_oci::{
    pack, sign_archive, Descriptor, ImageManifest, MirrorKeyring, PackageFiles,
    ARTIFACT_TYPE_PLUGIN, LAYER_TYPE_PLUGIN, MEDIA_TYPE_EMPTY, MEDIA_TYPE_MANIFEST,
};
use entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE;
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, RevocationSet, TrustEntry};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const E0950: &str = "ENTANGLE-E0950";
const E0951: &str = "ENTANGLE-E0951";

struct Home(TempDir);

impl Home {
    fn new() -> Self {
        let home = Self(TempDir::new().unwrap());
        std::fs::create_dir_all(home.path("")).unwrap();
        home
    }

    /// `~/.entangle/<name>`.
    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(".entangle").join(name)
    }

    /// A path outside `~/.entangle`.
    fn file(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn command(&self) -> Command {
        let mut cmd = Command::cargo_bin("entangle").expect("entangle binary built");
        cmd.env("HOME", self.0.path())
            .env_remove("SSL_CERT_DIR")
            .env_remove("ENTANGLE_OCI_REGISTRY");
        cmd
    }

    /// Exit code, stdout, stderr.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        output(self.command().args(args))
    }

    /// The set of revoked keys, changed as `entangle trust revoke` does.
    fn revoke(&self, key: &IdentityKeyPair) {
        RevocationSet::edit(&self.path(PUBLISHER_REVOCATIONS_FILE), |set| {
            set.revoke(key.fingerprint(), "leaked", 0, &kp(200))
        })
        .unwrap();
    }

    fn damage_set(&self) {
        std::fs::write(self.path(PUBLISHER_REVOCATIONS_FILE), "").unwrap();
    }

    fn save(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.file(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn nothing_installed(&self) {
        let plugins = std::fs::read_dir(self.path("plugins"))
            .map(|dir| dir.flatten().map(|e| e.path()).collect::<Vec<_>>())
            .unwrap_or_default();
        assert!(plugins.is_empty(), "{plugins:?}");
    }
}

fn output(cmd: &mut Command) -> (i32, String, String) {
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn kp(seed: u8) -> IdentityKeyPair {
    IdentityKeyPair::from_seed(&[seed; 32])
}

fn public_hex(key: &IdentityKeyPair) -> String {
    hex::encode(key.public().as_bytes())
}

fn trust(path: &Path, keys: &[&IdentityKeyPair]) {
    let mut ring = Keyring::new();
    for key in keys {
        ring.add(TrustEntry {
            fingerprint: key.fingerprint(),
            public_key: *key.public().as_bytes(),
            publisher_name: "test".into(),
            added_at: 0,
            note: String::new(),
        });
    }
    ring.save(path).unwrap();
}

fn files(key: &IdentityKeyPair, name: &str) -> PackageFiles {
    let wasm = format!("\0asm\x01\0\0\0 fake component for {name}").into_bytes();
    let manifest = format!(
        "[plugin]\nid = \"{}/{name}@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\n\
         runtime = \"wasm\"\ndescription = \"test plugin\"\n\n[capabilities]\n",
        key.fingerprint_hex()
    )
    .into_bytes();
    let signature = toml::to_string(&sign_artifact(&wasm, &manifest, key))
        .unwrap()
        .into_bytes();
    PackageFiles {
        manifest,
        wasm,
        signature,
        ..PackageFiles::default()
    }
}

fn seed(mock: &MockRegistry, repo: &str, tag: &str, files: &PackageFiles) {
    let package = pack(files).unwrap();
    let descriptor = |media_type: &str, digest: String, size: usize| Descriptor {
        media_type: media_type.into(),
        digest: digest.parse().unwrap(),
        size: size as u64,
        artifact_type: None,
        annotations: None,
    };
    let manifest = ImageManifest {
        schema_version: 2,
        media_type: MEDIA_TYPE_MANIFEST.into(),
        artifact_type: Some(ARTIFACT_TYPE_PLUGIN.into()),
        config: descriptor(MEDIA_TYPE_EMPTY, mock.put_blob(b"{}"), 2),
        layers: vec![descriptor(
            LAYER_TYPE_PLUGIN,
            mock.put_blob(&package),
            package.len(),
        )],
        annotations: None,
    };
    mock.put_manifest(
        repo,
        tag,
        MEDIA_TYPE_MANIFEST,
        &serde_json::to_vec(&manifest).unwrap(),
    );
}

/// The answer to every path that got a revoked key: `code`, no success, and
/// no advice to add the key again.
fn refused((exit, out, err): (i32, String, String), code: &str, what: &str) {
    let text = format!("{what}: exit {exit}\n{out}\n{err}");
    assert_ne!(exit, 0, "{text}");
    assert!(out.contains(code) || err.contains(code), "{text}");
    assert!(!format!("{out}{err}").contains("keyring add"), "{text}");
}

/// Run each command of `paths` with the publisher trusted (its key must not
/// be the reason of a failure), then revoked, then with a damaged set.
fn every_path_refuses(home: &Home, publisher: &IdentityKeyPair, paths: &[&[&str]]) {
    for args in paths {
        let (_, out, err) = home.run(args);
        for word in ["E0950", "E0951", "E0101", "not in the keyring"] {
            let text = format!("{out}{err}");
            assert!(
                !text.contains(word),
                "{args:?} before the revocation: {text}"
            );
        }
        std::fs::remove_dir_all(home.path("plugins")).unwrap_or_default();
    }
    home.revoke(publisher);
    for args in paths {
        refused(home.run(args), E0951, &format!("{args:?}"));
        home.nothing_installed();
    }
    home.damage_set();
    for args in paths {
        refused(home.run(args), E0950, &format!("{args:?}"));
        home.nothing_installed();
    }
}

#[test]
fn local_packages_of_a_revoked_publisher_are_refused() {
    let home = Home::new();
    let publisher = kp(1);
    trust(&home.path("keyring.toml"), &[&publisher]);
    // A keyring given on the command line is no way around the set.
    let ring = home.file("other-keyring.toml");
    trust(&ring, &[&publisher]);
    let ring = ring.to_str().unwrap();
    let archive = home.save(
        "one-0.1.0.tar.zst",
        &pack(&files(&publisher, "one")).unwrap(),
    );
    let packed = home.file("p.entanglepack");
    let packed = packed.to_str().unwrap();
    let (exit, _, err) = home.run(&["pack", &archive, "-o", packed]);
    assert_eq!(exit, 0, "{err}");
    let again = home.file("again.entanglepack");
    let again = again.to_str().unwrap();

    every_path_refuses(
        &home,
        &publisher,
        &[
            &["plugins", "install", &archive, "--no-load"],
            &["plugins", "install", packed, "--no-load"],
            &["plugins", "verify", &archive],
            &["plugins", "verify", &archive, "--keyring", ring],
            &["pack", &archive, "--force", "-o", again],
            &["pack", &archive, "--keyring", ring, "--force", "-o", again],
        ],
    );
}

/// A pack brings its publishers' keys. Consent to them does not lift a
/// revocation, and the refusal does not offer it.
#[test]
fn a_pack_of_a_revoked_publisher_is_refused_with_and_without_consent() {
    let sender = Home::new();
    let publisher = kp(1);
    trust(&sender.path("keyring.toml"), &[&publisher]);
    let archive = sender.save(
        "one-0.1.0.tar.zst",
        &pack(&files(&publisher, "one")).unwrap(),
    );
    let packed = sender.file("p.entanglepack");
    let packed = packed.to_str().unwrap();
    assert_eq!(sender.run(&["pack", &archive, "-o", packed]).0, 0);

    let home = Home::new();
    home.revoke(&publisher);
    let fingerprint = publisher.fingerprint_hex();
    let install = ["plugins", "install", packed, "--no-load"];
    let consent = [&install[..], &["--trust-pack-keys", &fingerprint]].concat();
    for args in [&install[..], &consent] {
        let answer = home.run(args);
        assert!(!answer.2.contains("--trust-pack-keys"), "{}", answer.2);
        refused(answer, E0951, "pack");
        home.nothing_installed();
        assert!(!home.path("keyring.toml").exists());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downloads_of_a_revoked_publisher_are_refused() {
    let publisher = kp(1);
    let mock = MockRegistry::start(MockOptions::default()).await;
    seed(&mock, "acme/one", "0.1.0", &files(&publisher, "one"));
    let ca = TestCa::generate();
    let ca_pem = ca.root_pem();
    let https = MockRegistry::start(MockOptions {
        tls: Some(ca),
        ..MockOptions::default()
    })
    .await;
    let archive = pack(&files(&publisher, "one")).unwrap();
    let id = format!("{}/one@0.1.0", publisher.fingerprint_hex());
    https.put_file("/one-0.1.0.tar.zst", &archive);
    https.put_file(
        "/one-0.1.0.tar.zst.sig",
        &sign_archive(&archive, &id, &publisher).unwrap(),
    );

    let home = Home::new();
    let ca_file = home.save("ca.pem", ca_pem.as_bytes());
    trust(&home.path("keyring.toml"), &[&publisher]);
    let sources = [
        format!("oci://{}/acme/one:0.1.0", mock.registry()),
        format!("{}/one-0.1.0.tar.zst", https.origin()),
    ];
    let install = |source: &str| {
        output(home.command().env("SSL_CERT_FILE", &ca_file).args([
            "plugins",
            "install",
            source,
            "--no-load",
        ]))
    };
    for source in &sources {
        let (exit, out, err) = install(source);
        assert_eq!(exit, 0, "{source}\n{out}\n{err}");
        std::fs::remove_dir_all(home.path("plugins")).unwrap();
    }
    home.revoke(&publisher);
    for source in &sources {
        refused(install(source), E0951, source);
        home.nothing_installed();
    }
    home.damage_set();
    for source in &sources {
        refused(install(source), E0950, source);
        home.nothing_installed();
    }
}

/// With its only mirror key revoked a client still wants a signed listing:
/// neither the listing of that key nor no listing at all is good enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_mirror_key_signs_no_listing() {
    let mock = MockRegistry::start(MockOptions::default()).await;
    let home = Home::new();
    let (publisher, mirror) = (kp(1), kp(77));
    trust(&home.path("keyring.toml"), &[&publisher]);
    for repo in ["acme/one", "acme/unsigned"] {
        seed(&mock, repo, "latest", &files(&publisher, "one"));
    }
    let keys_file = home.path("mirror-keys.toml");
    let mut keys = MirrorKeyring::new();
    keys.add_public_key(&mirror.public(), "test-mirror");
    keys.save(&keys_file).unwrap();
    let pem = home.save("mirror.pem", mirror.to_pem().as_bytes());
    let repo = format!("oci://{}/acme/one", mock.registry());
    let (exit, _, err) = home.run(&["plugins", "mirror-sign", &repo, "--key", &pem]);
    assert_eq!(exit, 0, "{err}");

    let floating = format!("{repo}:latest");
    let unsigned = format!("oci://{}/acme/unsigned:latest", mock.registry());
    let keys_file = keys_file.to_str().unwrap();
    let install = ["plugins", "install", &floating, "--no-load"];
    let tags = ["plugins", "tags", &repo, "--require-verified"];
    let tags_of = [&tags[..], &["--mirror-keys", keys_file]].concat();
    for args in [&install[..], &tags, &tags_of] {
        let (exit, out, err) = home.run(args);
        assert_eq!(exit, 0, "{args:?}\n{out}\n{err}");
    }
    std::fs::remove_dir_all(home.path("plugins")).unwrap();

    home.revoke(&mirror);
    for args in [&install[..], &tags, &tags_of] {
        refused(home.run(args), E0951, &format!("{args:?}"));
        home.nothing_installed();
    }
    let (exit, out, err) = home.run(&["plugins", "install", &unsigned, "--no-load"]);
    assert_ne!(exit, 0, "an unsigned tag was accepted\n{out}\n{err}");
    home.nothing_installed();

    home.damage_set();
    for args in [&install[..], &tags, &tags_of] {
        refused(home.run(args), E0950, &format!("{args:?}"));
        home.nothing_installed();
    }
}

/// `mirror-sign` refuses a publisher key. It cannot check that without a
/// usable keyring and set, and a revoked publisher key is still one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mirror_sign_needs_a_usable_keyring_to_check_the_key() {
    let mock = MockRegistry::start(MockOptions::default()).await;
    let home = Home::new();
    let publisher = kp(1);
    let ring = home.path("keyring.toml");
    trust(&ring, &[&publisher]);
    seed(&mock, "acme/one", "1.0.0", &files(&publisher, "one"));
    let repo = format!("oci://{}/acme/one", mock.registry());
    let publisher_pem = home.save("publisher.pem", publisher.to_pem().as_bytes());
    let mirror_pem = home.save("mirror.pem", kp(77).to_pem().as_bytes());
    let sign = |pem: &str| home.run(&["plugins", "mirror-sign", &repo, "--key", pem]);

    home.revoke(&publisher);
    let (exit, _, err) = sign(&publisher_pem);
    assert!(exit != 0 && err.contains("dedicated mirror key"), "{err}");
    home.damage_set();
    refused(sign(&mirror_pem), E0950, "mirror-sign");
    std::fs::remove_file(home.path(PUBLISHER_REVOCATIONS_FILE)).unwrap();
    std::fs::write(&ring, "not toml [").unwrap();
    let (exit, _, err) = sign(&mirror_pem);
    assert_ne!(exit, 0, "{err}");
    assert!(!mock.requests().iter().any(|r| r.method == "PUT"), "signed");
}

/// Release keys are another trust class, with the same set of revoked keys.
#[test]
fn a_revoked_release_key_verifies_no_release() {
    let home = Home::new();
    let key = kp(3);
    let artifact = home.save("entanglement-v1.0.0-x86_64.tar.gz", b"release bytes");
    let pem = home.save("release.pem", key.to_pem().as_bytes());
    let (exit, _, err) = home.run(&["release", "sign", &artifact, "--key", &pem]);
    assert_eq!(exit, 0, "{err}");
    let ring = home.file("ring.toml");
    trust(&ring, &[&key]);
    trust(&home.path("release-keyring.toml"), &[&key]);
    let public = public_hex(&key);
    let ring = ring.to_str().unwrap();
    every_path_refuses(
        &home,
        &key,
        &[
            &["release", "verify", &artifact],
            &["release", "verify", &artifact, "--release-keyring", ring],
            &["release", "verify", &artifact, "--release-key", &public],
        ],
    );
}

/// No command that trusts a key takes a revoked one, whether or not the
/// keyring has it already. Lifted, the key can be added again.
#[test]
fn a_revoked_key_is_added_to_no_keyring() {
    let home = Home::new();
    let key = kp(5);
    let public = public_hex(&key);
    let keyring = ["keyring", "add", &public, "--name", "p"];
    let release = ["release", "key", "add", &public, "--name", "r"];

    home.revoke(&key);
    for args in [&keyring, &release[..]] {
        refused(home.run(args), E0951, "absent");
    }
    assert!(!home.path("keyring.toml").exists());
    assert!(!home.path("release-keyring.toml").exists());

    trust(&home.path("keyring.toml"), &[&key]);
    refused(home.run(&keyring), E0951, "present");
    let (exit, out, err) = home.run(&["keyring", "list"]);
    assert_eq!(exit, 0, "{err}");
    assert!(out.contains("REVOKED"), "{out}");
    let (_, out, _) = home.run(&["keyring", "list", "--json"]);
    let list: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(list["revoked"][0], key.fingerprint_hex());
    assert_eq!(list["entries"].as_array().unwrap().len(), 1);

    RevocationSet::edit(&home.path(PUBLISHER_REVOCATIONS_FILE), |set| {
        set.lift(&key.fingerprint(), 1);
        Ok::<_, entangle_signing::RevocationError>(())
    })
    .unwrap();
    for args in [&keyring, &release[..]] {
        let (exit, out, err) = home.run(args);
        assert_eq!(exit, 0, "{out}\n{err}");
    }

    home.damage_set();
    for args in [&keyring, &release[..]] {
        refused(home.run(args), E0950, "damaged set");
    }
}
