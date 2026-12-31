//! A kernel and a metric registry whose publisher keyring is a file: a change
//! of the file counts from the next load on, and a file that cannot be used
//! refuses every load. Also the limits on the files of a package directory.

use std::path::{Path, PathBuf};

use entangle_runtime::{
    IntegrityError, Kernel, KernelConfig, KeyringSource, MetricRegistry, RuntimeError,
};
use entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE;
use entangle_signing::{
    package_io, sign_artifact, IdentityKeyPair, Keyring, KeyringError, PackageFileError,
    RevocationSet, TrustEntry, VerificationError,
};
use entangle_types::task::MetricRef;

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

fn entry(kp: &IdentityKeyPair) -> TrustEntry {
    TrustEntry {
        fingerprint: kp.fingerprint(),
        public_key: *kp.public().as_bytes(),
        publisher_name: "t".into(),
        added_at: 0,
        note: String::new(),
    }
}

/// A node with a keyring file, a publisher that it does not trust yet, and a
/// directory for that publisher's packages.
struct Node {
    tmp: tempfile::TempDir,
    kp: IdentityKeyPair,
    kernel: Kernel,
}

impl Node {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let source = KeyringSource::file(
            tmp.path().join("keyring.toml"),
            tmp.path().join(PUBLISHER_REVOCATIONS_FILE),
        );
        Self {
            kernel: Kernel::new(KernelConfig::default(), source).unwrap(),
            kp: IdentityKeyPair::generate(),
            tmp,
        }
    }

    fn keyring(&self) -> PathBuf {
        self.tmp.path().join("keyring.toml")
    }

    /// What `entangle keyring add` and `remove` do to the file.
    fn trust(&self, trusted: bool) {
        Keyring::edit(&self.keyring(), |kr| {
            if trusted {
                kr.add(entry(&self.kp));
            } else {
                kr.remove(&self.kp.fingerprint()).expect("was trusted");
            }
            Ok::<_, KeyringError>(())
        })
        .unwrap();
    }

    /// What `entangle trust revoke` does to the file.
    fn revoke(&self) {
        RevocationSet::edit(&self.revocations(), |set| {
            set.revoke(self.kp.fingerprint(), "", 0, &IdentityKeyPair::generate())
        })
        .unwrap();
    }

    fn revocations(&self) -> PathBuf {
        self.tmp.path().join(PUBLISHER_REVOCATIONS_FILE)
    }

    /// A signed package `<name>@0.1.0` holding `wasm`.
    fn package(&self, name: &str, wasm: &[u8], extra: &str) -> PathBuf {
        let dir = self.tmp.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = format!(
            "[plugin]\nid = \"{}/{name}@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\n\
             runtime = \"wasm\"\n{extra}",
            self.kp.fingerprint_hex()
        );
        let bundle = sign_artifact(wasm, manifest.as_bytes(), &self.kp);
        std::fs::write(dir.join("entangle.toml"), manifest).unwrap();
        std::fs::write(dir.join("plugin.wasm"), wasm).unwrap();
        std::fs::write(
            dir.join("plugin.wasm.sig"),
            toml::to_string(&bundle).unwrap(),
        )
        .unwrap();
        dir
    }
}

fn is_untrusted(e: &RuntimeError) -> bool {
    matches!(
        e,
        RuntimeError::Signing(VerificationError::UnknownPublisher)
    )
}

#[tokio::test]
async fn a_keyring_change_counts_from_the_next_load_on() {
    let node = Node::new();
    let (one, two) = (
        node.package("one", HELLO, ""),
        node.package("two", HELLO, ""),
    );

    // No file yet: nobody is trusted.
    let err = node.kernel.load_plugin_from_dir(&one).await.unwrap_err();
    assert!(is_untrusted(&err), "{err}");

    node.trust(true);
    let id = node.kernel.load_plugin_from_dir(&one).await.unwrap();

    node.trust(false);
    let err = node.kernel.load_plugin_from_dir(&two).await.unwrap_err();
    assert!(is_untrusted(&err), "{err}");
    // What was loaded before stays loaded, and cannot come back once unloaded.
    assert_eq!(node.kernel.list_plugins(), vec![id.clone()]);
    node.kernel.unload(&id).await.unwrap();
    let err = node.kernel.load_plugin_from_dir(&one).await.unwrap_err();
    assert!(is_untrusted(&err), "{err}");
}

/// The keys of the last good read must not be used: one of them may be the
/// key that the damaged edit was meant to remove.
#[tokio::test]
async fn a_damaged_keyring_refuses_every_load_until_it_is_fixed() {
    let node = Node::new();
    let dir = node.package("one", HELLO, "");
    node.trust(true);
    let good = std::fs::read(node.keyring()).unwrap();
    let id = node.kernel.load_plugin_from_dir(&dir).await.unwrap();
    node.kernel.unload(&id).await.unwrap();

    std::fs::write(node.keyring(), &good[..good.len() / 2]).unwrap();
    let err = node.kernel.load_plugin_from_dir(&dir).await.unwrap_err();
    assert!(
        matches!(err, RuntimeError::Keyring(KeyringError::Malformed { .. })),
        "{err}"
    );
    assert!(err.to_string().starts_with("ENTANGLE-E0437"), "{err}");

    // Not a file at all.
    std::fs::remove_file(node.keyring()).unwrap();
    std::fs::create_dir(node.keyring()).unwrap();
    let err = node.kernel.load_plugin_from_dir(&dir).await.unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0436"), "{err}");
    assert!(node.kernel.list_plugins().is_empty());

    std::fs::remove_dir(node.keyring()).unwrap();
    std::fs::write(node.keyring(), &good).unwrap();
    node.kernel.load_plugin_from_dir(&dir).await.unwrap();
}

/// The metric registry shares the kernel's source: a key counts from the next
/// load and the next comparison on (spec §7.5 Rule 2).
#[tokio::test]
async fn a_metric_publisher_is_checked_against_the_current_file() {
    let node = Node::new();
    let registry = MetricRegistry::new(node.kernel.keyring(), "submitter");
    // Trust is decided before the component is compiled, so any bytes do.
    let dir = node.package("metric", HELLO, "");
    let reference = MetricRef {
        plugin: format!("{}/metric@0.1.0", node.kp.fingerprint_hex())
            .parse()
            .unwrap(),
        publisher_key: *node.kp.public().as_bytes(),
        artifact_blake3: *blake3::hash(HELLO).as_bytes(),
    };
    let refused = |e: &IntegrityError| matches!(e, IntegrityError::MetricNotInKeyring { .. });

    assert!(refused(&registry.load_from_dir(&dir).unwrap_err()));
    assert!(refused(&registry.check_trusted(&reference).unwrap_err()));

    node.trust(true);
    registry.check_trusted(&reference).unwrap();
    let err = registry.load_from_dir(&dir).unwrap_err().to_string();
    assert!(
        err.contains("not an entangle:integrity/metric component"),
        "past the trust check: {err}"
    );

    node.trust(false);
    assert!(refused(&registry.load_from_dir(&dir).unwrap_err()));
    assert!(refused(
        &registry.compare(&reference, b"a", b"b").await.unwrap_err()
    ));

    std::fs::write(node.keyring(), "entries = 1").unwrap();
    for err in [
        registry.load_from_dir(&dir).unwrap_err(),
        registry.compare(&reference, b"a", b"b").await.unwrap_err(),
    ] {
        assert!(matches!(err, IntegrityError::KeyringUnusable(_)), "{err}");
        assert!(err.to_string().starts_with("ENTANGLE-E0437"), "{err}");
    }
}

/// A revocation wins over the keyring entry from the next load and the next
/// comparison on, and a set that cannot be used trusts nobody.
#[tokio::test]
async fn a_revoked_publisher_loads_nothing() {
    let node = Node::new();
    node.trust(true);
    let dir = node.package("one", HELLO, "");
    let registry = MetricRegistry::new(node.kernel.keyring(), "submitter");
    let reference = MetricRef {
        plugin: format!("{}/one@0.1.0", node.kp.fingerprint_hex())
            .parse()
            .unwrap(),
        publisher_key: *node.kp.public().as_bytes(),
        artifact_blake3: *blake3::hash(HELLO).as_bytes(),
    };
    registry.check_trusted(&reference).unwrap();

    node.revoke();
    let err = node.kernel.load_plugin_from_dir(&dir).await.unwrap_err();
    assert!(
        matches!(err, RuntimeError::Signing(VerificationError::Revoked(_))),
        "{err}"
    );
    for err in [
        registry.load_from_dir(&dir).unwrap_err(),
        registry.compare(&reference, b"a", b"b").await.unwrap_err(),
    ] {
        assert!(err.to_string().starts_with("ENTANGLE-E0951"), "{err}");
    }

    std::fs::write(node.revocations(), "").unwrap();
    let err = node.kernel.load_plugin_from_dir(&dir).await.unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0950"), "{err}");
    let err = registry.compare(&reference, b"a", b"b").await.unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0950"), "{err}");
}

/// The optional `[signature]` section must agree with the signer, for a metric
/// as for a plugin.
#[tokio::test]
async fn a_signature_section_naming_another_publisher_is_refused() {
    let node = Node::new();
    node.trust(true);
    let registry = MetricRegistry::new(node.kernel.keyring(), "submitter");
    for (name, section, code) in [
        (
            "other-publisher",
            format!("publisher = \"{}\"", "ab".repeat(16)),
            "ENTANGLE-E0105",
        ),
        (
            "other-algorithm",
            format!(
                "publisher = \"{}\"\nalgorithm = \"rsa\"",
                node.kp.fingerprint_hex()
            ),
            "ENTANGLE-E0103",
        ),
    ] {
        let dir = node.package(name, HELLO, &format!("\n[signature]\n{section}\n"));
        let err = registry.load_from_dir(&dir).unwrap_err().to_string();
        assert!(err.contains(code), "{err}");
        let err = node.kernel.load_plugin_from_dir(&dir).await.unwrap_err();
        assert!(err.to_string().contains(code), "{err}");
    }
}

fn sparse(path: &Path, len: u64) {
    std::fs::File::create(path).unwrap().set_len(len).unwrap();
}

fn assert_refused(err: &RuntimeError, why: &str) {
    assert!(
        matches!(err, RuntimeError::PackageFile(PackageFileError::Refused(_))),
        "{err}"
    );
    let text = err.to_string();
    assert!(
        text.starts_with("ENTANGLE-E0440") && text.contains(why),
        "{text}"
    );
}

/// The files are sparse: a loader without a limit would read them whole.
#[tokio::test]
async fn an_oversized_package_file_is_refused() {
    let node = Node::new();
    node.trust(true);
    for (name, file, max) in [
        ("manifest", "entangle.toml", package_io::MAX_MANIFEST_BYTES),
        ("wasm", "plugin.wasm", package_io::MAX_COMPONENT_BYTES),
        ("sig", "plugin.wasm.sig", package_io::MAX_SIGNATURE_BYTES),
        ("native", "plugin.bin", package_io::MAX_NATIVE_BYTES),
    ] {
        let dir = node.package(name, HELLO, "");
        if file == "plugin.bin" {
            std::fs::remove_file(dir.join("plugin.wasm")).unwrap();
        }
        sparse(&dir.join(file), max + 1);
        let err = node.kernel.load_plugin_from_dir(&dir).await.unwrap_err();
        assert_refused(&err, &format!("limit of {max} bytes"));
    }
}

#[tokio::test]
async fn a_link_or_fifo_in_a_package_is_refused_and_does_not_block() {
    let node = Node::new();
    node.trust(true);
    for file in ["entangle.toml", "plugin.wasm", "plugin.wasm.sig"] {
        let dir = node.package("p", HELLO, "");
        let path = dir.join(file);
        std::fs::remove_file(&path).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success());
        // Nobody opens the other end: a plain read would wait for ever.
        let load = node.kernel.load_plugin_from_dir(&dir);
        let err = tokio::time::timeout(std::time::Duration::from_secs(20), load)
            .await
            .expect("does not block")
            .unwrap_err();
        assert_refused(&err, "not a regular file");

        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &path).unwrap();
        let err = node.kernel.load_plugin_from_dir(&dir).await.unwrap_err();
        assert_refused(&err, "symbolic link");
        std::fs::remove_file(&path).unwrap();
    }
}

#[tokio::test]
async fn a_damaged_signature_bundle_names_the_file() {
    let node = Node::new();
    node.trust(true);
    let dir = node.package("p", HELLO, "");
    std::fs::write(dir.join("plugin.wasm.sig"), "version = [").unwrap();
    let err = node.kernel.load_plugin_from_dir(&dir).await.unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PackageFile(PackageFileError::MalformedSignature { .. })
        ),
        "{err}"
    );
    let text = err.to_string();
    assert!(
        text.starts_with("ENTANGLE-E0441") && text.contains("plugin.wasm.sig"),
        "{text}"
    );
}
